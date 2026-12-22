/*
 * Copyright (C) 2026 The Bergfried Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * bergfried-dpid: passive application detection with nDPI.
 *
 * Watches the first packets of every flow on the configured interfaces
 * (libpcap, a copy of the traffic, never inline), classifies them with
 * nDPI and enforces Bergfried policies through pf: the server address of
 * a matching flow is added to the pf table of the policy and the state is
 * killed. pf stays the only component that blocks; when this daemon stops,
 * traffic keeps flowing.
 *
 * Configuration (written by the Bergfried compiler), one directive per line:
 *   license lgpl|full
 *   interface <device>
 *   stats <file>
 *   rule <table> <source nets|any> <protocol,protocol,cat:category,...>
 *   exclude <net>        own networks and gateways, never added to a table
 *   expire <seconds>     remove blocked addresses after this time (default 3600)
 *   watch, steer, steer-log   like rule, for policies that do not block: report
 *                        the protocol, fill the table (gateway, shaper) or both
 *   pass                 like rule, an exception: later rules do not apply
 *   events <file>        append one JSON line per block (Bergfried event log)
 *
 * Usage:
 *   bergfried-dpid -c <config> [-d]           run in the foreground (-d: log to stderr)
 *   bergfried-dpid -c <config> -r <pcap> [-n] read a capture file (-n: dry run)
 *   bergfried-dpid -l [lgpl|full]             list protocols and categories (JSON)
 */

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pcap.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <ndpi/ndpi_api.h>

#define MAX_INTERFACES 16
#define MAX_RULES 256
#define MAX_NETS 64
#define MAX_PROTOS 128
#define MAX_EXCLUDES 256
#define FLOW_BUCKETS 65536
#define MAX_FLOWS 200000
#define FLOW_IDLE_SECS 120
#define MAX_DETECT_PACKETS 32
#define RECENT_SIZE 4096
#define WATCH_ONLY 1	/* report the protocol */
#define WATCH_STEER 2	/* put the address into the table (gateway, shaper) */
#define RECENT_SECS 60
#define PFCTL "/sbin/pfctl"

struct net {
	int family;
	uint8_t addr[16];
	int bits;
};

struct rule {
	char table[64];
	int any;
	struct net nets[MAX_NETS];
	int num_nets;
	char protos[MAX_PROTOS][48];
	int num_protos;
	int watch;	/* pass policy: never block, see classified() */
	int log;
	uint64_t hits;
};

struct addr {
	int family;
	uint8_t a[16];
};

struct flow {
	struct flow *next;
	struct addr client, server;
	uint16_t cport, sport;
	uint8_t l4;
	uint8_t done;
	uint16_t packets;
	time_t last_seen;
	struct ndpi_flow_struct *ndpi;
};

struct stat_entry {
	char client[INET6_ADDRSTRLEN];
	char proto[64];
	uint64_t flows;
	uint64_t blocked;
	struct stat_entry *next;
};

static struct rule rules[MAX_RULES];
static int num_rules;
static struct net excludes[MAX_EXCLUDES];
static int num_excludes;
static char interfaces[MAX_INTERFACES][32];
static int num_interfaces;
static char stats_file[512];
static char events_file[512];
static int license_full;
static int expire_secs = 3600;
static int dry_run;
static int foreground;
static volatile sig_atomic_t running = 1;
static volatile sig_atomic_t reload = 0;

static struct ndpi_detection_module_struct *ndpi;
static struct flow *buckets[FLOW_BUCKETS];
static unsigned long num_flows;
static struct stat_entry *stats;
static uint64_t total_flows, total_blocked;
static time_t started;

static struct {
	struct addr server;
	int rule;
	time_t when;
} recent[RECENT_SIZE];

static void
logmsg(int prio, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	if (foreground || dry_run) {
		vfprintf(stderr, fmt, ap);
		fputc('\n', stderr);
	} else {
		vsyslog(prio, fmt, ap);
	}
	va_end(ap);
}

static void
lower(char *s)
{
	for (; *s; s++)
		*s = (char)tolower((unsigned char)*s);
}

/* ------------------------------------------------------------- config */

static int
parse_net(const char *text, struct net *net)
{
	char buf[64], *slash;

	snprintf(buf, sizeof(buf), "%s", text);
	slash = strchr(buf, '/');
	if (slash != NULL)
		*slash++ = '\0';
	if (inet_pton(AF_INET, buf, net->addr) == 1) {
		net->family = AF_INET;
		net->bits = slash ? atoi(slash) : 32;
		return net->bits >= 0 && net->bits <= 32 ? 0 : -1;
	}
	if (inet_pton(AF_INET6, buf, net->addr) == 1) {
		net->family = AF_INET6;
		net->bits = slash ? atoi(slash) : 128;
		return net->bits >= 0 && net->bits <= 128 ? 0 : -1;
	}
	return -1;
}

static int
load_config(const char *filename)
{
	FILE *fp;
	char line[8192];

	fp = fopen(filename, "r");
	if (fp == NULL) {
		logmsg(LOG_ERR, "unable to open %s: %s", filename, strerror(errno));
		return -1;
	}
	num_rules = 0;
	num_excludes = 0;
	num_interfaces = 0;
	/* never block loopback, multicast or broadcast addresses */
	{
		const char *builtin[] = {"127.0.0.0/8", "::1/128", "224.0.0.0/4", "ff00::/8", "255.255.255.255/32",
		    "0.0.0.0/32", "fe80::/10"};
		size_t k;

		for (k = 0; k < sizeof(builtin) / sizeof(builtin[0]); k++)
			if (parse_net(builtin[k], &excludes[num_excludes]) == 0)
				num_excludes++;
	}
	license_full = 0;
	expire_secs = 3600;
	stats_file[0] = '\0';
	events_file[0] = '\0';
	while (fgets(line, sizeof(line), fp) != NULL) {
		char *argv[4] = {NULL}, *p = line, *save = NULL;
		int argc = 0;

		line[strcspn(line, "\r\n")] = '\0';
		if (line[0] == '#' || line[0] == '\0')
			continue;
		while (argc < 4 && (argv[argc] = strtok_r(argc == 0 ? p : NULL, " \t", &save)) != NULL)
			argc++;
		if (argc == 2 && strcmp(argv[0], "license") == 0) {
			license_full = strcmp(argv[1], "full") == 0;
		} else if (argc == 2 && strcmp(argv[0], "interface") == 0 && num_interfaces < MAX_INTERFACES) {
			snprintf(interfaces[num_interfaces++], sizeof(interfaces[0]), "%s", argv[1]);
		} else if (argc == 2 && strcmp(argv[0], "exclude") == 0 && num_excludes < MAX_EXCLUDES) {
			if (parse_net(argv[1], &excludes[num_excludes]) == 0)
				num_excludes++;
		} else if (argc == 2 && strcmp(argv[0], "expire") == 0) {
			expire_secs = atoi(argv[1]);
			if (expire_secs < 60)
				expire_secs = 60;
		} else if (argc == 2 && strcmp(argv[0], "events") == 0) {
			snprintf(events_file, sizeof(events_file), "%s", argv[1]);
		} else if (argc == 2 && strcmp(argv[0], "stats") == 0) {
			snprintf(stats_file, sizeof(stats_file), "%s", argv[1]);
		} else if (argc == 4 && (strcmp(argv[0], "rule") == 0 || strcmp(argv[0], "watch") == 0 ||
		    strcmp(argv[0], "pass") == 0 ||
		    strcmp(argv[0], "steer") == 0 || strcmp(argv[0], "steer-log") == 0) && num_rules < MAX_RULES) {
			struct rule *r = &rules[num_rules];
			char *item, *save2 = NULL;

			memset(r, 0, sizeof(*r));
			snprintf(r->table, sizeof(r->table), "%s", argv[1]);
			if (strcmp(argv[0], "watch") == 0 || strcmp(argv[0], "pass") == 0)
				r->watch = WATCH_ONLY;
			else if (argv[0][0] == 's')
				r->watch = WATCH_STEER;
			r->log = strcmp(argv[0], "steer") != 0 && strcmp(argv[0], "pass") != 0;
			if (strcmp(argv[2], "any") == 0) {
				r->any = 1;
			} else {
				for (item = strtok_r(argv[2], ",", &save2); item != NULL && r->num_nets < MAX_NETS;
				    item = strtok_r(NULL, ",", &save2)) {
					if (parse_net(item, &r->nets[r->num_nets]) == 0)
						r->num_nets++;
					else
						logmsg(LOG_WARNING, "rule %s: invalid network %s", r->table, item);
				}
			}
			save2 = NULL;
			for (item = strtok_r(argv[3], ",", &save2); item != NULL && r->num_protos < MAX_PROTOS;
			    item = strtok_r(NULL, ",", &save2)) {
				snprintf(r->protos[r->num_protos], sizeof(r->protos[0]), "%s", item);
				lower(r->protos[r->num_protos++]);
			}
			num_rules++;
		} else {
			logmsg(LOG_WARNING, "ignoring config line: %s", line);
		}
	}
	fclose(fp);
	return 0;
}

/* --------------------------------------------------------------- nDPI */

static struct ndpi_detection_module_struct *
init_ndpi(int full)
{
	struct ndpi_detection_module_struct *mod;

	mod = ndpi_init_detection_module(NULL, full ? NDPI_LICENSE_NOT_FOR_PROFIT_LGPL : NDPI_LICENSE_FOR_PROFIT_LGPL);
	if (mod == NULL)
		return NULL;
	if (ndpi_finalize_initialization(mod) != 0) {
		ndpi_exit_detection_module(mod);
		return NULL;
	}
	return mod;
}

static void
json_string(FILE *fp, const char *s)
{
	fputc('"', fp);
	for (; *s; s++) {
		if (*s == '"' || *s == '\\')
			fputc('\\', fp);
		if ((unsigned char)*s >= 0x20)
			fputc(*s, fp);
	}
	fputc('"', fp);
}

static int
list_protocols(int full)
{
	struct ndpi_detection_module_struct *mod;
	u_int i, n;
	int first = 1, out;

	/* nDPI reports dissectors left out on stdout, keep the JSON clean */
	fflush(stdout);
	out = dup(STDOUT_FILENO);
	dup2(STDERR_FILENO, STDOUT_FILENO);
	mod = init_ndpi(full);
	fflush(stdout);
	dup2(out, STDOUT_FILENO);
	close(out);
	if (mod == NULL)
		return 1;
	n = ndpi_get_num_protocols(mod);
	printf("{\"license\": \"%s\", \"protocols\": [", full ? "full" : "lgpl");
	for (i = 1; i < n; i++) {
		const char *name = ndpi_get_proto_name(mod, i);

		if (name == NULL || strcmp(name, "Unknown") == 0)
			continue;
		printf("%s{\"id\": %u, \"name\": ", first ? "" : ", ", i);
		json_string(stdout, name);
		printf(", \"category\": ");
		json_string(stdout, ndpi_category_get_name(mod, ndpi_get_proto_category(mod,
		    (ndpi_protocol){ .proto = { .master_protocol = NDPI_PROTOCOL_UNKNOWN, .app_protocol = i } })));
		printf(", \"breed\": ");
		json_string(stdout, ndpi_get_proto_breed_name(ndpi_get_proto_breed(mod, i)));
		printf("}");
		first = 0;
	}
	printf("]}\n");
	ndpi_exit_detection_module(mod);
	return 0;
}

/* -------------------------------------------------------- enforcement */

static int
in_net(const struct addr *a, const struct net *n)
{
	int bytes, bits;

	if (a->family != n->family)
		return 0;
	bytes = n->bits / 8;
	bits = n->bits % 8;
	if (memcmp(a->a, n->addr, bytes) != 0)
		return 0;
	if (bits == 0)
		return 1;
	return ((a->a[bytes] ^ n->addr[bytes]) & (0xff << (8 - bits))) == 0;
}

static int
excluded(const struct addr *a)
{
	int i;

	for (i = 0; i < num_excludes; i++)
		if (in_net(a, &excludes[i]))
			return 1;
	return 0;
}

static int
in_source(const struct rule *r, const struct addr *a)
{
	int i;

	if (r->any)
		return 1;
	for (i = 0; i < r->num_nets; i++)
		if (in_net(a, &r->nets[i]))
			return 1;
	return 0;
}

/*
 * Which side is local? The capture may start in the middle of a flow, so the
 * first packet does not always come from the client. The local side is the
 * one inside the source networks of the rule, for "any" the one inside the
 * own networks.
 * :return 1 when a matches as local side and b is the remote side to block
 */
static int
local_remote(const struct rule *r, const struct addr *a, const struct addr *b)
{
	if (!in_source(r, a))
		return 0;
	if (!r->any && in_source(r, b))
		return !excluded(b);
	return !excluded(b);
}

static int
rule_matches(const struct rule *r, const char *master, const char *app, const char *category)
{
	int i;
	char cat[80];

	snprintf(cat, sizeof(cat), "cat:%s", category);
	lower(cat);
	for (i = 0; i < r->num_protos; i++) {
		if (strcmp(r->protos[i], app) == 0 || strcmp(r->protos[i], master) == 0 ||
		    strcmp(r->protos[i], cat) == 0)
			return 1;
	}
	return 0;
}

static void
run_pfctl(char *const argv[])
{
	pid_t pid;
	int status;

	if (dry_run) {
		int i;

		fprintf(stdout, "DRYRUN");
		for (i = 0; argv[i] != NULL; i++)
			fprintf(stdout, " %s", argv[i]);
		fputc('\n', stdout);
		return;
	}
	pid = fork();
	if (pid == 0) {
		int fd = open("/dev/null", O_RDWR);

		if (fd >= 0) {
			dup2(fd, STDOUT_FILENO);
			dup2(fd, STDERR_FILENO);
		}
		execv(PFCTL, argv);
		_exit(127);
	} else if (pid > 0) {
		waitpid(pid, &status, 0);
	}
}

static void
addr_str(const struct addr *a, char *buf, size_t len)
{
	inet_ntop(a->family, a->a, buf, (socklen_t)len);
}

static int
recently_blocked(const struct addr *server, int rule, time_t now)
{
	unsigned h = 2166136261u;
	int i;

	for (i = 0; i < 16; i++)
		h = (h ^ server->a[i]) * 16777619u;
	h = (h ^ (unsigned)rule) % RECENT_SIZE;
	if (recent[h].rule == rule && recent[h].when + RECENT_SECS > now &&
	    memcmp(&recent[h].server, server, sizeof(*server)) == 0)
		return 1;
	recent[h].server = *server;
	recent[h].rule = rule;
	recent[h].when = now;
	return 0;
}

static struct stat_entry *
stat_for(const char *client, const char *proto)
{
	struct stat_entry *e;

	for (e = stats; e != NULL; e = e->next)
		if (strcmp(e->client, client) == 0 && strcmp(e->proto, proto) == 0)
			return e;
	e = calloc(1, sizeof(*e));
	if (e == NULL)
		return NULL;
	snprintf(e->client, sizeof(e->client), "%s", client);
	snprintf(e->proto, sizeof(e->proto), "%s", proto);
	e->next = stats;
	stats = e;
	return e;
}

/*
 * guessed: nDPI gave up and guessed from the port, such a result is counted
 * but never blocks (port 443 is not proof of TLS, port 1194 not of OpenVPN)
 */
static void
write_event(const struct rule *r, const char *protocol, const char *local, const char *remote, time_t now)
{
	FILE *fp;
	struct stat st;

	if (events_file[0] == '\0' || dry_run)
		return;
	/* the collector reads it every minute; never let it grow without bounds */
	if (stat(events_file, &st) == 0 && st.st_size > 20 * 1024 * 1024)
		if (truncate(events_file, 0) != 0)
			return;
	fp = fopen(events_file, "a");
	if (fp == NULL)
		return;
	fprintf(fp, "{\"time\": %ld, \"table\": ", (long)now);
	json_string(fp, r->table);
	fprintf(fp, ", \"protocol\": ");
	json_string(fp, protocol);
	fprintf(fp, ", \"src\": ");
	json_string(fp, local);
	fprintf(fp, ", \"dst\": ");
	json_string(fp, remote);
	fprintf(fp, ", \"action\": \"%s\"}\n", r->watch ? "watch" : "block");
	fclose(fp);
}

static void
classified(struct flow *f, ndpi_protocol proto, time_t now, int guessed)
{
	char master[48], app[48], category[48], client[INET6_ADDRSTRLEN], server[INET6_ADDRSTRLEN];
	const char *shown;
	struct stat_entry *e;
	int i;

	snprintf(master, sizeof(master), "%s", ndpi_get_proto_name(ndpi, proto.proto.master_protocol));
	snprintf(app, sizeof(app), "%s", ndpi_get_proto_name(ndpi, proto.proto.app_protocol));
	snprintf(category, sizeof(category), "%s", ndpi_category_get_name(ndpi, proto.category));
	shown = proto.proto.app_protocol != NDPI_PROTOCOL_UNKNOWN ? app : master;
	addr_str(&f->client, client, sizeof(client));
	addr_str(&f->server, server, sizeof(server));
	total_flows++;
	{
		char label[64];

		snprintf(label, sizeof(label), "%s%s", shown, guessed ? " (guessed)" : "");
		e = stat_for(client, label);
	}
	if (e != NULL)
		e->flows++;
	lower(master);
	lower(app);
	if (dry_run)
		printf("FLOW %s %s:%u -> %s:%u proto=%s/%s category=%s%s\n", f->l4 == 6 ? "tcp" : "udp", client,
		    f->cport, server, f->sport, master, app, category, guessed ? " guessed" : "");
	if (guessed)
		return;
	/* "unknown" as a selector means that nothing at all was recognised */
	if (strcmp(app, "unknown") == 0 && strcmp(master, "unknown") != 0)
		app[0] = '\0';
	else if (strcmp(master, "unknown") == 0 && strcmp(app, "unknown") != 0)
		master[0] = '\0';
	for (i = 0; i < num_rules; i++) {
		const struct addr *local, *remote;
		char *localstr, *remotestr;

		if (!rule_matches(&rules[i], master, app, category))
			continue;
		if (local_remote(&rules[i], &f->client, &f->server)) {
			local = &f->client;
			remote = &f->server;
			localstr = client;
			remotestr = server;
		} else if (local_remote(&rules[i], &f->server, &f->client)) {
			local = &f->server;
			remote = &f->client;
			localstr = server;
			remotestr = client;
		} else {
			continue;
		}
		(void)local;
		rules[i].hits++;
		if (!rules[i].watch) {
			total_blocked++;
			if (e != NULL)
				e->blocked++;
		}
		if (!recently_blocked(remote, i, now)) {
			char *add[] = {PFCTL, "-t", rules[i].table, "-T", "add", remotestr, NULL};
			char *kill[] = {PFCTL, "-k", localstr, "-k", remotestr, NULL};

			if (!rules[i].watch)
				logmsg(LOG_NOTICE, "%s: %s from %s to %s blocked", rules[i].table, shown, localstr,
				    remotestr);
			if (rules[i].log)
				write_event(&rules[i], shown, localstr, remotestr, now);
			if (rules[i].watch != WATCH_ONLY)
				run_pfctl(add);
			/* steered connections go on, the next ones take the new way */
			if (!rules[i].watch)
				run_pfctl(kill);
		}
		break;
	}
}

/*
 * confidence nDPI has in a result: only real inspection results (or known
 * addresses of a service) block, port guesses and aggressive or partial
 * matches are only counted
 */
static int
confident(const struct ndpi_flow_struct *flow)
{
	switch (flow->confidence) {
	case NDPI_CONFIDENCE_DPI:
	case NDPI_CONFIDENCE_DPI_CACHE:
	case NDPI_CONFIDENCE_CUSTOM_RULE:
	case NDPI_CONFIDENCE_MATCH_BY_IP:
		return 1;
	default:
		return 0;
	}
}

static int
known(ndpi_protocol proto)
{
	return proto.proto.app_protocol != NDPI_PROTOCOL_UNKNOWN || proto.proto.master_protocol != NDPI_PROTOCOL_UNKNOWN;
}

/* ---------------------------------------------------------- flow table */

static unsigned
flow_hash(const struct addr *a, const struct addr *b, uint16_t pa, uint16_t pb, uint8_t l4)
{
	unsigned h = 2166136261u, x = 0;
	int i;

	/* symmetric: both directions end up in the same bucket */
	for (i = 0; i < 16; i++)
		x += (unsigned)(a->a[i] + b->a[i]) * (unsigned)(i + 1);
	x += (unsigned)pa + pb + l4;
	for (i = 0; i < 4; i++)
		h = (h ^ ((x >> (i * 8)) & 0xff)) * 16777619u;
	return h % FLOW_BUCKETS;
}

static struct flow *
flow_lookup(struct addr *src, struct addr *dst, uint16_t sport, uint16_t dport, uint8_t l4, time_t now)
{
	unsigned h = flow_hash(src, dst, sport, dport, l4);
	struct flow *f;

	for (f = buckets[h]; f != NULL; f = f->next) {
		if (f->l4 != l4)
			continue;
		if ((memcmp(&f->client, src, sizeof(*src)) == 0 && memcmp(&f->server, dst, sizeof(*dst)) == 0 &&
		    f->cport == sport && f->sport == dport) ||
		    (memcmp(&f->client, dst, sizeof(*dst)) == 0 && memcmp(&f->server, src, sizeof(*src)) == 0 &&
		    f->cport == dport && f->sport == sport))
			return f;
	}
	if (num_flows >= MAX_FLOWS)
		return NULL;
	f = calloc(1, sizeof(*f));
	if (f == NULL)
		return NULL;
	f->ndpi = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
	if (f->ndpi == NULL) {
		free(f);
		return NULL;
	}
	memset(f->ndpi, 0, SIZEOF_FLOW_STRUCT);
	/* the sender of the first packet seen is the client */
	f->client = *src;
	f->server = *dst;
	f->cport = sport;
	f->sport = dport;
	f->l4 = l4;
	f->last_seen = now;
	f->next = buckets[h];
	buckets[h] = f;
	num_flows++;
	return f;
}

static void
flow_free(struct flow *f)
{
	if (f->ndpi != NULL)
		ndpi_flow_free(f->ndpi);
	free(f);
}

static void
expire_flows(time_t now)
{
	int i;

	for (i = 0; i < FLOW_BUCKETS; i++) {
		struct flow **pp = &buckets[i];

		while (*pp != NULL) {
			struct flow *f = *pp;

			if (f->last_seen + FLOW_IDLE_SECS < now) {
				*pp = f->next;
				if (!f->done) {
					ndpi_protocol p = ndpi_detection_giveup(ndpi, f->ndpi);

					if (known(p))
						classified(f, p, now, !confident(f->ndpi));
				}
				flow_free(f);
				num_flows--;
			} else {
				pp = &f->next;
			}
		}
	}
}

/* ------------------------------------------------------------- packets */

static void
process_ip(const uint8_t *ip, size_t len, uint64_t time_ms)
{
	struct addr src, dst;
	uint8_t l4;
	size_t hlen;
	uint16_t sport = 0, dport = 0;
	struct flow *f;
	time_t now = (time_t)(time_ms / 1000);
	ndpi_protocol proto;

	memset(&src, 0, sizeof(src));
	memset(&dst, 0, sizeof(dst));
	if (len < 20)
		return;
	if ((ip[0] >> 4) == 4) {
		hlen = (size_t)(ip[0] & 0x0f) * 4;
		if (hlen < 20 || len < hlen)
			return;
		if ((ip[6] & 0x1f) != 0 || ip[7] != 0)
			return; /* not the first fragment */
		src.family = dst.family = AF_INET;
		memcpy(src.a, ip + 12, 4);
		memcpy(dst.a, ip + 16, 4);
		l4 = ip[9];
	} else if ((ip[0] >> 4) == 6) {
		if (len < 40)
			return;
		hlen = 40;
		src.family = dst.family = AF_INET6;
		memcpy(src.a, ip + 8, 16);
		memcpy(dst.a, ip + 24, 16);
		l4 = ip[6];
	} else {
		return;
	}
	if (l4 != 6 && l4 != 17)
		return;
	if (len < hlen + 4)
		return;
	sport = (uint16_t)((ip[hlen] << 8) | ip[hlen + 1]);
	dport = (uint16_t)((ip[hlen + 2] << 8) | ip[hlen + 3]);

	f = flow_lookup(&src, &dst, sport, dport, l4, now);
	if (f == NULL)
		return;
	f->last_seen = now;
	if (f->done)
		return;
	proto = ndpi_detection_process_packet(ndpi, f->ndpi, ip, (unsigned short)len, time_ms, NULL);
	f->packets++;
	if (known(proto) && f->ndpi->confidence != NDPI_CONFIDENCE_MATCH_BY_IP && confident(f->ndpi)) {
		f->done = 1;
		classified(f, proto, now, 0);
	} else if (f->packets >= MAX_DETECT_PACKETS) {
		/* a match by address alone, a guess or nothing: decide now */
		f->done = 1;
		if (!known(proto))
			proto = ndpi_detection_giveup(ndpi, f->ndpi);
		/* neither recognised nor guessed after this many packets: "unknown" */
		classified(f, proto, now, known(proto) && !confident(f->ndpi));
	}
	if (f->done && f->ndpi != NULL) {
		/* detection finished: keep the flow entry, release the nDPI state */
		ndpi_flow_free(f->ndpi);
		f->ndpi = NULL;
	}
}

static void
on_packet(u_char *user, const struct pcap_pkthdr *hdr, const u_char *data)
{
	int dlt = *(int *)user;
	size_t off = 0;
	uint16_t type;
	uint64_t time_ms = (uint64_t)hdr->ts.tv_sec * 1000 + (uint64_t)hdr->ts.tv_usec / 1000;

	if (dlt == DLT_EN10MB) {
		if (hdr->caplen < 14)
			return;
		type = (uint16_t)((data[12] << 8) | data[13]);
		off = 14;
		while ((type == 0x8100 || type == 0x88a8) && hdr->caplen >= off + 4) {
			type = (uint16_t)((data[off + 2] << 8) | data[off + 3]);
			off += 4;
		}
		if (type != 0x0800 && type != 0x86dd)
			return;
	} else if (dlt == DLT_NULL || dlt == DLT_LOOP) {
		off = 4;
	} else if (dlt == DLT_RAW) {
		off = 0;
	} else {
		return;
	}
	if (hdr->caplen <= off)
		return;
	process_ip(data + off, hdr->caplen - off, time_ms);
}

static void
write_stats(time_t now)
{
	char tmp[600];
	FILE *fp;
	struct stat_entry *e;
	int i, first = 1;

	if (stats_file[0] == '\0' || dry_run)
		return;
	snprintf(tmp, sizeof(tmp), "%s.tmp", stats_file);
	fp = fopen(tmp, "w");
	if (fp == NULL)
		return;
	fprintf(fp, "{\"started\": %ld, \"updated\": %ld, \"license\": \"%s\", \"flows\": %lu, \"active_flows\": %lu, "
	    "\"blocked\": %lu, \"rules\": {", (long)started, (long)now, license_full ? "full" : "lgpl",
	    (unsigned long)total_flows, num_flows, (unsigned long)total_blocked);
	for (i = 0; i < num_rules; i++) {
		fprintf(fp, "%s", i ? ", " : "");
		json_string(fp, rules[i].table);
		fprintf(fp, ": %lu", (unsigned long)rules[i].hits);
	}
	fprintf(fp, "}, \"clients\": [");
	for (e = stats; e != NULL; e = e->next) {
		fprintf(fp, "%s{\"client\": ", first ? "" : ", ");
		json_string(fp, e->client);
		fprintf(fp, ", \"protocol\": ");
		json_string(fp, e->proto);
		fprintf(fp, ", \"flows\": %lu, \"blocked\": %lu}", (unsigned long)e->flows, (unsigned long)e->blocked);
		first = 0;
	}
	fprintf(fp, "]}\n");
	fclose(fp);
	rename(tmp, stats_file);
}

static void
expire_tables(void)
{
	char secs[16];
	int i;

	snprintf(secs, sizeof(secs), "%d", expire_secs);
	for (i = 0; i < num_rules; i++) {
		char *argv[] = {PFCTL, "-t", rules[i].table, "-T", "expire", secs, NULL};

		run_pfctl(argv);
	}
}

static void
on_signal(int sig)
{
	if (sig == SIGHUP)
		reload = 1;
	else
		running = 0;
}

static void
usage(void)
{
	fprintf(stderr, "usage: bergfried-dpid -c config [-d] | -c config -r file.pcap [-n] | -l [lgpl|full]\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	const char *config = NULL, *readfile = NULL;
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t *handles[MAX_INTERFACES];
	int dlts[MAX_INTERFACES];
	struct pollfd pfds[MAX_INTERFACES];
	time_t last_expire = 0, last_stats = 0, last_tables = 0;
	int ch, i, opened = 0;

	while ((ch = getopt(argc, argv, "c:dr:nl")) != -1) {
		switch (ch) {
		case 'c': config = optarg; break;
		case 'd': foreground = 1; break;
		case 'r': readfile = optarg; break;
		case 'n': dry_run = 1; break;
		case 'l':
			return list_protocols(optind < argc && strcmp(argv[optind], "full") == 0);
		default: usage();
		}
	}
	if (config == NULL || load_config(config) != 0)
		usage();
	openlog("bergfried-dpid", LOG_PID, LOG_DAEMON);
	ndpi = init_ndpi(license_full);
	if (ndpi == NULL) {
		logmsg(LOG_ERR, "unable to initialise nDPI");
		return 1;
	}
	started = time(NULL);

	if (readfile != NULL) {
		pcap_t *p = pcap_open_offline(readfile, errbuf);
		int dlt;

		if (p == NULL) {
			logmsg(LOG_ERR, "%s", errbuf);
			return 1;
		}
		dlt = pcap_datalink(p);
		pcap_loop(p, -1, on_packet, (u_char *)&dlt);
		pcap_close(p);
		expire_flows(time(NULL) + 2 * FLOW_IDLE_SECS + 100000000);
		printf("TOTAL flows=%lu blocked=%lu\n", (unsigned long)total_flows, (unsigned long)total_blocked);
		ndpi_exit_detection_module(ndpi);
		return 0;
	}

	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	signal(SIGHUP, on_signal);
	signal(SIGPIPE, SIG_IGN);
	for (i = 0; i < num_interfaces; i++) {
		pcap_t *p = pcap_create(interfaces[i], errbuf);

		if (p == NULL) {
			logmsg(LOG_ERR, "%s: %s", interfaces[i], errbuf);
			continue;
		}
		pcap_set_snaplen(p, 2048);
		pcap_set_promisc(p, 0);
		pcap_set_timeout(p, 200);
		pcap_set_immediate_mode(p, 1);
		pcap_set_buffer_size(p, 8 * 1024 * 1024);
		if (pcap_activate(p) < 0) {
			logmsg(LOG_ERR, "%s: %s", interfaces[i], pcap_geterr(p));
			pcap_close(p);
			continue;
		}
		pcap_setnonblock(p, 1, errbuf);
		handles[opened] = p;
		dlts[opened] = pcap_datalink(p);
		pfds[opened].fd = pcap_get_selectable_fd(p);
		pfds[opened].events = POLLIN;
		opened++;
		logmsg(LOG_NOTICE, "watching %s", interfaces[i]);
	}
	if (opened == 0) {
		logmsg(LOG_ERR, "no interface could be opened");
		return 1;
	}
	logmsg(LOG_NOTICE, "started with %d rules, nDPI %s, license %s", num_rules, ndpi_revision(),
	    license_full ? "full (not-for-profit)" : "LGPL only");

	while (running) {
		time_t now;

		if (poll(pfds, (nfds_t)opened, 1000) > 0) {
			for (i = 0; i < opened; i++)
				if (pfds[i].revents & POLLIN)
					pcap_dispatch(handles[i], 512, on_packet, (u_char *)&dlts[i]);
		}
		now = time(NULL);
		if (reload) {
			reload = 0;
			memset(recent, 0, sizeof(recent));
			if (load_config(config) == 0)
				logmsg(LOG_NOTICE, "configuration reloaded, %d rules", num_rules);
		}
		if (now - last_expire >= 10) {
			expire_flows(now);
			last_expire = now;
		}
		if (now - last_stats >= 30) {
			write_stats(now);
			last_stats = now;
		}
		if (now - last_tables >= 300) {
			expire_tables();
			last_tables = now;
		}
	}
	write_stats(time(NULL));
	for (i = 0; i < opened; i++)
		pcap_close(handles[i]);
	ndpi_exit_detection_module(ndpi);
	logmsg(LOG_NOTICE, "stopped");
	return 0;
}
