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
 *   inline <divert port> decide in the data path instead of on a copy, see below
 *   closed <ifname>      inline: block TCP and UDP of this interface while the worker does not work (repeatable)
 *
 * Inline: ipfw hands every packet of the watched interfaces to a divert
 * socket and only what this daemon hands back goes on. A connection that
 * matches is dropped at the packet that gives it away, without a table and
 * therefore without other services on the same address. pf has decided
 * before, its rules stay in force. Traffic that ipfw does not see (proxied by
 * Squid, policy routed) is handled as before, on the copy. A guard process
 * owns the ipfw rules and removes them as soon as the worker dies or hangs,
 * or blocks the interfaces that must not go on without inspection.
 *
 * Rights: whoever reads packets from outside has none. The process that inspects
 * opens its captures and the divert socket, then gives up root and sees an
 * empty directory instead of the system. A helper that never sees a packet does
 * what needs rights, from a fixed list: put an address into the table of a
 * rule, kill its states, expire the tables, write events, statistics and log.
 *
 * Usage:
 *   bergfried-dpid -c <config> [-d]           run in the foreground (-d: log to stderr)
 *   bergfried-dpid -c <config> -r <pcap> [-n] [-i] read a capture file (-n: dry run, -i: as if inline)
 *   bergfried-dpid -l [lgpl|full]             list protocols and categories (JSON)
 */

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <pcap.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#ifdef __FreeBSD__
#include <sys/procctl.h>
#include <sys/sysctl.h>
#endif
#include <netinet/in.h>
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
#define IPFW "/sbin/ipfw"
#define IPFW_SET "7"		/* our rules, removed in one step */
#define IPFW_CLOSED "6"		/* what blocks while nobody inspects, only one of the two sets is enabled */
/* new rules are put together here, disabled, and then take the place of the old ones in one step */
#define IPFW_NEW "12"
#define IPFW_CLOSED_NEW "13"
#define IPFW_TABLE_NEW IPFW_TABLE "_new"
#define IPFW_OWN "2890"		/* own networks do not pass the daemon */
#define IPFW_DIVERT 2900
#define IPFW_NEXT "2990"	/* before the captive portal (3000) and the shaper (60000) of OPNsense */
#define IPFW_TABLE "bergfried_own"
#define HOOKS "/usr/local/opnsense/scripts/shaper/sync_fw_hooks.py"
#define BATCH 256
#define MAX_PENDING 4096
#define PENDING_MS 1500
#define HANG_SECS 8
#define EMPTY "/var/empty"
#define NO_RIGHTS 28021		/* user and group of the inspection, belongs to nobody else */
#define MAX_STATS (8 * 1024 * 1024)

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
	uint8_t drop;		/* inline: no further packet passes */
	uint8_t midstream;	/* the beginning is missing, "unknown" means nothing */
	uint8_t claimed;	/* inline: seen from the inside */
	uint16_t packets;
	time_t last_seen;
	struct ndpi_flow_struct *ndpi;
};

struct flows {
	struct flow *buckets[FLOW_BUCKETS];
	unsigned long count;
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
static char closed[MAX_INTERFACES][32];
static int num_closed;
/* an interface can go away and come back (OpenVPN, WireGuard), then its capture has to be opened again */
static struct {
	pcap_t *handle;
	int dlt;
	time_t tried;
	int gone;	/* was not there, or not up, since the last attempt */
	uint64_t packets;
} captures[MAX_INTERFACES];
static char stats_file[512];
static char events_file[512];
static int license_full;
static int expire_secs = 3600;
static int dry_run;
static int simulate;
static int foreground;
static volatile sig_atomic_t running = 1;
static volatile sig_atomic_t reload = 0;

static struct ndpi_detection_module_struct *ndpi;
static struct flows watched, inlined;
static int inline_port;
static uint64_t inline_packets, inline_dropped, inline_failed;
static struct stat_entry *stats;
static uint64_t total_flows, total_blocked;
static time_t started;
/* a connection of our own that has to be recognised, see probe() */
static time_t probe_good;
static int probing, probe_hit;
/* an interface has come or gone, do not wait with the statistics */
static int news;

static struct {
	struct addr server;
	int rule;
	time_t when;
} recent[RECENT_SIZE];

/* what the inspection asks its helper for */
struct request {
	char kind;	/* b: block, e: event, x: expire, s: part of the statistics, w: write them, l: log */
	int rule;	/* number of the rule, for l the priority */
	struct addr local, remote;
	uint32_t len;
	char text[4000];
};
static int helper = -1;

static void
ask(struct request *r, const char *text, size_t len)
{
	size_t size, at = 0;

	r->len = (uint32_t)(len < sizeof(r->text) ? len : sizeof(r->text));
	memcpy(r->text, text, r->len);
	size = offsetof(struct request, text) + r->len;
	while (at < size) {
		ssize_t n = write(helper, (const char *)r + at, size - at);

		if (n > 0) {
			at += (size_t)n;
		} else if (n == 0 || errno != EINTR) {
			running = 0;	/* without the helper nothing is blocked any more, start again */
			return;
		}
	}
}

static void
logmsg(int prio, const char *fmt, ...)
{
	va_list ap;

	if (helper >= 0) {
		struct request r;
		char text[1024];

		memset(&r, 0, offsetof(struct request, text));
		r.kind = 'l';
		r.rule = prio;
		va_start(ap, fmt);
		vsnprintf(text, sizeof(text), fmt, ap);
		va_end(ap);
		ask(&r, text, strlen(text));
		return;
	}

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
	num_closed = 0;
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
	inline_port = 0;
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
		} else if (argc == 2 && strcmp(argv[0], "closed") == 0 && num_closed < MAX_INTERFACES) {
			snprintf(closed[num_closed++], sizeof(closed[0]), "%s", argv[1]);
		} else if (argc == 2 && strcmp(argv[0], "exclude") == 0 && num_excludes < MAX_EXCLUDES) {
			if (parse_net(argv[1], &excludes[num_excludes]) == 0)
				num_excludes++;
		} else if (argc == 2 && strcmp(argv[0], "expire") == 0) {
			expire_secs = atoi(argv[1]);
			if (expire_secs < 60)
				expire_secs = 60;
		} else if (argc == 2 && strcmp(argv[0], "inline") == 0) {
			inline_port = atoi(argv[1]);
			if (inline_port < 1 || inline_port > 65535)
				inline_port = 0;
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

static int
run(char *const argv[])
{
	pid_t pid;
	int status = 0;

	if (dry_run) {
		int i;

		fprintf(stdout, "DRYRUN");
		for (i = 0; argv[i] != NULL; i++)
			fprintf(stdout, " %s", argv[i]);
		fputc('\n', stdout);
		return 0;
	}
	pid = fork();
	if (pid == 0) {
		int fd = open("/dev/null", O_RDWR);

		if (fd >= 0) {
			dup2(fd, STDOUT_FILENO);
			dup2(fd, STDERR_FILENO);
		}
		execv(argv[0], argv);
		_exit(127);
	} else if (pid > 0) {
		while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
			;
		return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	}
	return -1;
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
write_event(int rule, const char *protocol, const struct addr *from, const struct addr *to)
{
	char local[INET6_ADDRSTRLEN], remote[INET6_ADDRSTRLEN];
	const struct rule *r = &rules[rule];
	FILE *fp;
	struct stat st;

	if (events_file[0] == '\0' || dry_run)
		return;
	if (helper >= 0) {
		struct request q;

		memset(&q, 0, offsetof(struct request, text));
		q.kind = 'e';
		q.rule = rule;
		q.local = *from;
		q.remote = *to;
		ask(&q, protocol, strlen(protocol));
		return;
	}
	addr_str(from, local, sizeof(local));
	addr_str(to, remote, sizeof(remote));
	/* the collector reads it every minute; never let it grow without bounds */
	if (stat(events_file, &st) == 0 && st.st_size > 20 * 1024 * 1024)
		if (truncate(events_file, 0) != 0)
			return;
	fp = fopen(events_file, "a");
	if (fp == NULL)
		return;
	fprintf(fp, "{\"time\": %ld, \"table\": ", (long)time(NULL));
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

/* the address into the table; steered connections go on, the next ones take the new way */
static void
block(int rule, const struct addr *local, const struct addr *remote)
{
	char localstr[INET6_ADDRSTRLEN], remotestr[INET6_ADDRSTRLEN];
	char *add[] = {PFCTL, "-t", rules[rule].table, "-T", "add", remotestr, NULL};
	char *kill[] = {PFCTL, "-k", localstr, "-k", remotestr, NULL};

	if (helper >= 0) {
		struct request q;

		memset(&q, 0, offsetof(struct request, text));
		q.kind = 'b';
		q.rule = rule;
		q.local = *local;
		q.remote = *remote;
		ask(&q, "", 0);
		return;
	}
	addr_str(local, localstr, sizeof(localstr));
	addr_str(remote, remotestr, sizeof(remotestr));
	run(add);
	if (!rules[rule].watch)
		run(kill);
}

static void
classified(struct flow *f, ndpi_protocol proto, time_t now, int guessed, int in_path)
{
	char master[48], app[48], category[48], client[INET6_ADDRSTRLEN], server[INET6_ADDRSTRLEN];
	const char *shown;
	struct stat_entry *e;
	int i;

	if (probing) {
		probe_hit = !guessed && proto.proto.app_protocol != NDPI_PROTOCOL_UNKNOWN && strcasecmp(ndpi_get_proto_name(ndpi, proto.proto.app_protocol), "bittorrent") == 0;
		return;
	}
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
		rules[i].hits++;
		if (in_path && !rules[i].watch)
			f->drop = 1;
		if (!rules[i].watch) {
			total_blocked++;
			if (e != NULL)
				e->blocked++;
		}
		if (!recently_blocked(remote, i, now)) {
			if (!rules[i].watch)
				logmsg(LOG_NOTICE, "%s: %s from %s to %s blocked", rules[i].table, shown, localstr,
				    remotestr);
			if (rules[i].log)
				write_event(i, shown, local, remote);
			if (f->drop)
				break;
			if (rules[i].watch != WATCH_ONLY)
				block(i, local, remote);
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
flow_lookup(struct flows *t, const struct addr *src, const struct addr *dst, uint16_t sport, uint16_t dport, uint8_t l4,
    time_t now, int create)
{
	unsigned h = flow_hash(src, dst, sport, dport, l4);
	struct flow *f;

	for (f = t->buckets[h]; f != NULL; f = f->next) {
		if (f->l4 != l4)
			continue;
		if ((memcmp(&f->client, src, sizeof(*src)) == 0 && memcmp(&f->server, dst, sizeof(*dst)) == 0 &&
		    f->cport == sport && f->sport == dport) ||
		    (memcmp(&f->client, dst, sizeof(*dst)) == 0 && memcmp(&f->server, src, sizeof(*src)) == 0 &&
		    f->cport == dport && f->sport == sport))
			return f;
	}
	if (!create || t->count >= MAX_FLOWS)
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
	f->next = t->buckets[h];
	t->buckets[h] = f;
	t->count++;
	return f;
}

static void
flow_free(struct flow *f)
{
	if (f->ndpi != NULL)
		ndpi_flow_free(f->ndpi);
	free(f);
}

/*
 * In inline mode the copy decides only for what does not pass the divert
 * socket. Its verdicts wait until the socket had a chance to see the
 * connection as well.
 */
static struct {
	struct flow flow;
	ndpi_protocol proto;
	int guessed;
	uint64_t due;
} pending[MAX_PENDING];
static unsigned pending_head, pending_tail;

static uint64_t
now_ms(void)
{
	struct timeval tv;

	gettimeofday(&tv, NULL);
	return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000;
}

static void
decided(struct flows *t, struct flow *f, ndpi_protocol proto, time_t now, int guessed)
{
	if (t == &watched && inline_port && !dry_run) {
		if (pending_head - pending_tail >= MAX_PENDING)
			return;
		pending[pending_head % MAX_PENDING].flow = *f;
		pending[pending_head % MAX_PENDING].flow.ndpi = NULL;
		pending[pending_head % MAX_PENDING].proto = proto;
		pending[pending_head % MAX_PENDING].guessed = guessed;
		pending[pending_head++ % MAX_PENDING].due = now_ms() + PENDING_MS;
		return;
	}
	classified(f, proto, now, guessed, t == &inlined);
}

static void
settle(uint64_t ms)
{
	for (; pending_tail != pending_head && pending[pending_tail % MAX_PENDING].due <= ms; pending_tail++) {
		struct flow *f = &pending[pending_tail % MAX_PENDING].flow, *seen;

		seen = flow_lookup(&inlined, &f->client, &f->server, f->cport, f->sport, f->l4, 0, 0);
		if (seen == NULL || !seen->claimed)
			classified(f, pending[pending_tail % MAX_PENDING].proto, (time_t)(ms / 1000),
			    pending[pending_tail % MAX_PENDING].guessed, 0);
	}
}

static void
expire_flows(struct flows *t, time_t now)
{
	int i;

	for (i = 0; i < FLOW_BUCKETS; i++) {
		struct flow **pp = &t->buckets[i];

		while (*pp != NULL) {
			struct flow *f = *pp;

			if (f->last_seen + FLOW_IDLE_SECS < now) {
				*pp = f->next;
				if (!f->done) {
					ndpi_protocol p = ndpi_detection_giveup(ndpi, f->ndpi);

					if (known(p))
						decided(t, f, p, now, !confident(f->ndpi));
				}
				flow_free(f);
				t->count--;
			} else {
				pp = &f->next;
			}
		}
	}
}

/* ------------------------------------------------------------- packets */

static struct flow *
process_ip(struct flows *t, const uint8_t *ip, size_t len, uint64_t time_ms)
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
		return NULL;
	if ((ip[0] >> 4) == 4) {
		hlen = (size_t)(ip[0] & 0x0f) * 4;
		if (hlen < 20 || len < hlen)
			return NULL;
		if ((ip[6] & 0x1f) != 0 || ip[7] != 0)
			return NULL; /* not the first fragment */
		src.family = dst.family = AF_INET;
		memcpy(src.a, ip + 12, 4);
		memcpy(dst.a, ip + 16, 4);
		l4 = ip[9];
	} else if ((ip[0] >> 4) == 6) {
		if (len < 40)
			return NULL;
		hlen = 40;
		src.family = dst.family = AF_INET6;
		memcpy(src.a, ip + 8, 16);
		memcpy(dst.a, ip + 24, 16);
		l4 = ip[6];
	} else {
		return NULL;
	}
	if (l4 != 6 && l4 != 17)
		return NULL;
	if (len < hlen + 4)
		return NULL;
	sport = (uint16_t)((ip[hlen] << 8) | ip[hlen + 1]);
	dport = (uint16_t)((ip[hlen + 2] << 8) | ip[hlen + 3]);

	f = flow_lookup(t, &src, &dst, sport, dport, l4, now, 1);
	if (f == NULL)
		return NULL;
	f->last_seen = now;
	if (f->done)
		return f;
	if (f->packets == 0 && l4 == 6 && len >= hlen + 14)
		f->midstream = (ip[hlen + 13] & 0x02) == 0;
	proto = ndpi_detection_process_packet(ndpi, f->ndpi, ip, (unsigned short)len, time_ms, NULL);
	f->packets++;
	if (known(proto) && f->ndpi->confidence != NDPI_CONFIDENCE_MATCH_BY_IP && confident(f->ndpi)) {
		f->done = 1;
		decided(t, f, proto, now, 0);
	} else if (f->packets >= MAX_DETECT_PACKETS) {
		/* a match by address alone, a guess or nothing: decide now */
		f->done = 1;
		if (!known(proto))
			proto = ndpi_detection_giveup(ndpi, f->ndpi);
		/* neither recognised nor guessed after this many packets: "unknown" */
		if (known(proto) || !f->midstream)
			decided(t, f, proto, now, known(proto) && !confident(f->ndpi));
	}
	if (f->done && f->ndpi != NULL) {
		/* detection finished: keep the flow entry, release the nDPI state */
		ndpi_flow_free(f->ndpi);
		f->ndpi = NULL;
	}
	return f;
}

/* ------------------------------------------------------------- inline */

static uint32_t
sum(const uint8_t *p, size_t n, uint32_t s)
{
	for (; n > 1; n -= 2, p += 2)
		s += (uint32_t)(p[0] << 8 | p[1]);
	return n ? s + (uint32_t)(p[0] << 8) : s;
}

static void
store_sum(uint8_t *p, uint32_t s)
{
	s = (s >> 16) + (s & 0xffff);
	s = ~(s + (s >> 16)) & 0xffff;
	p[0] = (uint8_t)(s >> 8);
	p[1] = (uint8_t)s;
}

/*
 * The answer to a dropped TCP packet: the sender learns at once that the
 * connection is over and does not wait for a timeout.
 * :return length of the packet in out, 0 when there is nothing to answer
 */
static size_t
build_reset(const uint8_t *ip, size_t len, uint8_t out[60])
{
	int v6 = (ip[0] >> 4) == 6;
	size_t h = v6 ? 40 : (size_t)(ip[0] & 15) * 4, o = v6 ? 40 : 20;
	const uint8_t *t = ip + h;
	uint32_t seq, payload;

	if ((v6 ? ip[6] : ip[9]) != 6 || len < h + 20 || (t[13] & 0x04) != 0)
		return 0;
	payload = (uint32_t)(len - h);
	if (payload < (uint32_t)(t[12] >> 4) * 4)
		return 0;
	payload -= (uint32_t)(t[12] >> 4) * 4;
	/* SYN and FIN count as one byte each */
	payload += (t[13] & 0x01) + ((t[13] >> 1) & 0x01);
	memset(out, 0, 60);
	if (v6) {
		out[0] = 0x60;
		out[5] = 20;
		out[6] = 6;
		out[7] = 64;
		memcpy(out + 8, ip + 24, 16);
		memcpy(out + 24, ip + 8, 16);
	} else {
		out[0] = 0x45;
		out[3] = 40;
		out[6] = 0x40;
		out[8] = 64;
		out[9] = 6;
		memcpy(out + 12, ip + 16, 4);
		memcpy(out + 16, ip + 12, 4);
		store_sum(out + 10, sum(out, 20, 0));
	}
	memcpy(out + o, t + 2, 2);
	memcpy(out + o + 2, t, 2);
	if (t[13] & 0x10)
		memcpy(out + o + 4, t + 8, 4);
	memcpy(&seq, t + 4, 4);
	seq = htonl(ntohl(seq) + payload);
	memcpy(out + o + 8, &seq, 4);
	out[o + 12] = 0x50;
	out[o + 13] = 0x14;	/* RST, ACK */
	store_sum(out + o + 16, sum(out + (v6 ? 8 : 12), v6 ? 52 : 28, 6 + 20));
	return o + 20;
}

/* :return 1 when the packet may go on */
static int
inline_verdict(const uint8_t *ip, size_t len, uint64_t time_ms, int from_inside)
{
	struct flow *f = process_ip(&inlined, ip, len, time_ms);

	inline_packets++;
	if (f == NULL)
		return 1;
	if (from_inside)
		f->claimed = 1;
	if (!f->drop)
		return 1;
	inline_dropped++;
	return 0;
}

#ifdef __FreeBSD__
static int
open_divert(int port)
{
	struct sockaddr_in sin;
	int fd, size;

	fd = socket(PF_DIVERT, SOCK_RAW, 0);
	if (fd < 0)
		return -1;
	/* room for bursts, as much as the system allows */
	for (size = 16 * 1024 * 1024; size > 65536; size /= 2)
		if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) == 0)
			break;
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)port);
	if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void
read_divert(int fd)
{
	static uint8_t buf[65536];
	uint64_t ms = now_ms();
	int i;

	for (i = 0; i < BATCH; i++) {
		struct sockaddr_in from;
		socklen_t slen = sizeof(from);
		ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &slen);
		int incoming;

		if (n <= 0)
			return;
		incoming = from.sin_addr.s_addr != INADDR_ANY;
		if (!inline_verdict(buf, (size_t)n, ms, incoming)) {
			uint8_t out[60];
			size_t o = build_reset(buf, (size_t)n, out);

			from.sin_addr.s_addr = INADDR_ANY;
			if (o > 0)
				(void)sendto(fd, out, o, 0, (struct sockaddr *)&from, slen);
			continue;
		}
		if (incoming) {
			/*
			 * pf comes before ipfw here and has allowed the packet.
			 * Handed back as incoming it would pass pf again, which
			 * forgets where ipfw was: the packet would circle for ever.
			 * So it goes on as outgoing, with one hop less.
			 */
			from.sin_addr.s_addr = INADDR_ANY;
			if ((buf[0] >> 4) == 4) {
				uint32_t c = (uint32_t)(buf[10] << 8 | buf[11]) + 0x100;

				if (buf[8] <= 1)
					continue;
				buf[8]--;
				c = (c >> 16) + (c & 0xffff);
				buf[10] = (uint8_t)(c >> 8);
				buf[11] = (uint8_t)c;
			} else {
				if (buf[7] <= 1)
					continue;
				buf[7]--;
			}
		}
		if (sendto(fd, buf, (size_t)n, 0, (struct sockaddr *)&from, slen) < 0)
			inline_failed++;
	}
}

#define CALL(...) run((char *const[]){__VA_ARGS__, NULL})

static void
rules_remove(void)
{
	CALL(IPFW, "-q", "delete", "set", IPFW_SET);
	CALL(IPFW, "-q", "delete", "set", IPFW_CLOSED);
	CALL(IPFW, "-q", "delete", "set", IPFW_NEW);
	CALL(IPFW, "-q", "delete", "set", IPFW_CLOSED_NEW);
}

/* own networks go on without the daemon, in both sets */
static void
rules_own(char *set)
{
	CALL(IPFW, "-q", "add", IPFW_OWN, "set", set, "skipto", IPFW_NEXT, "ip", "from", "any", "to",
	    "table(" IPFW_TABLE ")", "in");
	CALL(IPFW, "-q", "add", IPFW_OWN, "set", set, "skipto", IPFW_NEXT, "ip", "from",
	    "table(" IPFW_TABLE ")", "to", "any", "out");
}

static void
rules_leave(void)
{
	int off = 0;

	rules_remove();
	CALL(IPFW, "-q", "table", IPFW_TABLE, "destroy");
	/* nobody else uses ipfw: switch it off again */
	if (CALL("/bin/sh", "/etc/rc.d/ipfw", "enabled") != 0) {
		sysctlbyname("net.inet.ip.fw.enable", NULL, NULL, &off, sizeof(off));
		sysctlbyname("net.inet6.ip6.fw.enable", NULL, NULL, &off, sizeof(off));
	}
}

/*
 * Outgoing packets have to pass ipfw before pf, incoming ones pf before
 * ipfw. Otherwise pf removes the mark of a packet that comes back from the
 * divert socket and ipfw diverts it again, for ever.
 */
static int
hooks_in_order(void)
{
	FILE *fp = popen("/sbin/pfilctl heads 2>/dev/null", "r");
	char line[256], dir[16], hook[64];
	int family = 0, seen[3][4] = {{0}}, n[3][2] = {{0}}, f;

	if (fp == NULL)
		return 0;
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (sscanf(line, " %15s %63s", dir, hook) == 2 && (strcmp(dir, "In") == 0 || strcmp(dir, "Out") == 0)) {
			int out = dir[0] == 'O';

			n[family][out]++;
			if (strncmp(hook, "ipfw:", 5) == 0)
				seen[family][out] = n[family][out];
			else if (strncmp(hook, "pf:", 3) == 0)
				seen[family][out + 2] = n[family][out];
		} else {
			family = sscanf(line, " %15s", dir) != 1 ? 0 : strcmp(dir, "inet") == 0 ? 1 :
			    strcmp(dir, "inet6") == 0 ? 2 : 0;
		}
	}
	pclose(fp);
	for (f = 1; f <= 2; f++) {
		if (seen[f][0] == 0 || seen[f][1] == 0)
			return 0;
		if ((seen[f][2] != 0 && seen[f][2] > seen[f][0]) || (seen[f][3] != 0 && seen[f][3] < seen[f][1]))
			return 0;
	}
	return 1;
}

/*
 * The old rules stay in force until the new ones are complete: a network that must not go on without inspection
 * would otherwise be open for a moment with every start of the worker, and what connects then is never inspected.
 * :param divert: 1: to the worker, 0: nobody inspects, block the interfaces that want that
 * :return 0 when the rules are in force
 */
static int
rules_install(int divert)
{
	char number[16], port[16], net[80], addr[INET6_ADDRSTRLEN];
	int i, on = 1;

	snprintf(number, sizeof(number), "%d", IPFW_DIVERT);
	snprintf(port, sizeof(port), "%d", inline_port);
	/* the last word is always "allow", whatever the default of the module is */
	if (CALL(IPFW, "-q", "list", "65533") != 0)
		CALL(IPFW, "-q", "add", "65533", "allow", "ip", "from", "any", "to", "any");
	/* in the wrong order a diverted packet comes back for ever */
	if (!divert || !hooks_in_order())
		CALL(IPFW, "-q", "set", "disable", IPFW_SET, "enable", IPFW_CLOSED);
	CALL(IPFW, "-q", "set", "disable", IPFW_NEW, IPFW_CLOSED_NEW);
	CALL(IPFW, "-q", "delete", "set", IPFW_NEW);
	CALL(IPFW, "-q", "delete", "set", IPFW_CLOSED_NEW);
	CALL(IPFW, "-q", "table", IPFW_TABLE, "create", "type", "addr");
	CALL(IPFW, "-q", "table", IPFW_TABLE_NEW, "destroy");
	CALL(IPFW, "-q", "table", IPFW_TABLE_NEW, "create", "type", "addr");
	for (i = 0; i < num_excludes; i++) {
		inet_ntop(excludes[i].family, excludes[i].addr, addr, sizeof(addr));
		snprintf(net, sizeof(net), "%s/%d", addr, excludes[i].bits);
		CALL(IPFW, "-q", "table", IPFW_TABLE_NEW, "add", net);
	}
	CALL(IPFW, "-q", "table", IPFW_TABLE, "swap", IPFW_TABLE_NEW);
	CALL(IPFW, "-q", "table", IPFW_TABLE_NEW, "destroy");
	rules_own(IPFW_NEW);
	if (num_closed > 0)
		rules_own(IPFW_CLOSED_NEW);
	for (i = 0; i < num_closed; i++) {
		CALL(IPFW, "-q", "add", number, "set", IPFW_CLOSED_NEW, "deny", "{", "tcp", "or", "udp", "}", "from",
		    "any", "to", "not", "me", "in", "recv", closed[i]);
		CALL(IPFW, "-q", "add", number, "set", IPFW_CLOSED_NEW, "deny", "{", "tcp", "or", "udp", "}", "from",
		    "not", "me", "to", "any", "out", "xmit", closed[i]);
	}
	/* the kernel answers an expired packet (traceroute), not we */
	CALL(IPFW, "-q", "add", IPFW_OWN, "set", IPFW_NEW, "skipto", IPFW_NEXT, "ip4", "from", "any", "to", "any",
	    "in", "ipttl", "1");
	for (i = 0; i < num_interfaces; i++) {
		CALL(IPFW, "-q", "add", number, "set", IPFW_NEW, "divert", port, "{", "tcp", "or", "udp", "}", "from",
		    "any", "to", "not", "me", "in", "recv", interfaces[i]);
		CALL(IPFW, "-q", "add", number, "set", IPFW_NEW, "divert", port, "{", "tcp", "or", "udp", "}", "from",
		    "not", "me", "to", "any", "out", "xmit", interfaces[i]);
	}
	CALL(IPFW, "-q", "set", "swap", IPFW_CLOSED, IPFW_CLOSED_NEW);
	CALL(IPFW, "-q", "set", "swap", IPFW_SET, IPFW_NEW);
	CALL(IPFW, "-q", "delete", "set", IPFW_CLOSED_NEW);
	CALL(IPFW, "-q", "delete", "set", IPFW_NEW);
	sysctlbyname("net.inet.ip.fw.enable", NULL, NULL, &on, sizeof(on));
	sysctlbyname("net.inet6.ip6.fw.enable", NULL, NULL, &on, sizeof(on));
	if (!divert)
		return 0;
	/* pf before ipfw for incoming packets, the other way round for outgoing ones */
	if (!hooks_in_order() && access(HOOKS, X_OK) == 0)
		CALL(HOOKS);
	if (!hooks_in_order()) {
		static int told;

		rules_remove();
		if (!told++)
			logmsg(LOG_ERR, "inline: ipfw and pf are in the wrong order, connections are decided on the copy");
		return -1;
	}
	CALL(IPFW, "-q", "set", "enable", IPFW_SET, "disable", IPFW_CLOSED);
	logmsg(LOG_NOTICE, "inline: connections are decided in the data path");
	return 0;
}

static int
rules_present(void)
{
	char number[16];
	int on = 0;
	size_t len = sizeof(on);

	snprintf(number, sizeof(number), "%d", IPFW_DIVERT);
	return sysctlbyname("net.inet.ip.fw.enable", &on, &len, NULL, 0) == 0 && on == 1 &&
	    CALL(IPFW, "-q", "list", number) == 0;
}

/* nobody inspects any more: let the traffic pass, or block it where that was chosen */
static void
rules_pause(void)
{
	if (num_closed == 0) {
		rules_remove();
		return;
	}
	/* one step, not a packet slips through in between */
	CALL(IPFW, "-q", "set", "disable", IPFW_SET, "enable", IPFW_CLOSED);
	if (!rules_present())
		rules_install(0);
}

/*
 * The guard never touches a packet. It starts the worker, lets ipfw divert
 * only while the worker shows signs of life, and puts the rules back when
 * OPNsense has loaded its own set.
 * :return in the worker: descriptor for the signs of life, in the guard: -1
 */
static int
guard(const char *config)
{
	int failures = 0;

	/* ipfw blocks everything by default, this must be set before it is loaded */
	CALL("/bin/kenv", "net.inet.ip.fw.default_to_accept=1");
	CALL("/sbin/kldload", "-n", "ipfw", "ipdivert");
	rules_remove();
	if (num_closed > 0)
		rules_install(0);
	while (running) {
		int fd[2], sig = SIGTERM, active = 0;
		time_t alive = time(NULL), since = alive, again = 0, asked = 0;
		struct pollfd pfd;
		pid_t worker;

		if (pipe(fd) != 0)
			return -1;
		worker = fork();
		if (worker == 0) {
			close(fd[0]);
			procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &sig);
			fcntl(fd[1], F_SETFL, O_NONBLOCK);
			return fd[1];
		}
		close(fd[1]);
		if (worker < 0) {
			close(fd[0]);
			return -1;
		}
		pfd.fd = fd[0];
		pfd.events = POLLIN;
		while (running) {
			char beat[64];
			int n = poll(&pfd, 1, 1000);

			if (reload) {
				reload = 0;
				if (load_config(config) == 0 && inline_port && active)
					again = rules_install(1) == 0 ? 0 : time(NULL) + 60;
				/* it starts again for that, which is no failure */
				asked = time(NULL);
				kill(worker, SIGHUP);
			}
			if (n > 0) {
				if (read(fd[0], beat, sizeof(beat)) <= 0)
					break;
				alive = time(NULL);
				if (!active) {
					again = rules_install(1) == 0 ? 0 : alive + 60;
					active = 1;
				}
			}
			if (time(NULL) - alive > HANG_SECS + (active ? 0 : 60))
				break;
			/* OPNsense has loaded its own rules or moved the hooks */
			if (active && time(NULL) >= again && (!rules_present() || !hooks_in_order()))
				again = rules_install(1) == 0 ? 0 : time(NULL) + 60;
			if (!active && num_closed > 0 && !rules_present())
				rules_install(0);
		}
		/* first the traffic, then clean up */
		if (running)
			rules_pause();
		else
			rules_remove();
		if (running && time(NULL) - asked <= 5) {
			kill(worker, SIGKILL);
			waitpid(worker, NULL, 0);
			close(fd[0]);
			continue;
		}
		if (running) {
			logmsg(LOG_ERR, "inline: worker stopped, traffic %s, restarting",
			    num_closed > 0 ? "of the chosen interfaces is blocked" : "passes without it");
			kill(worker, SIGKILL);
			failures = time(NULL) - since > 600 ? 1 : failures + 1;
		} else {
			kill(worker, SIGTERM);
		}
		waitpid(worker, NULL, 0);
		close(fd[0]);
		if (running)
			sleep((unsigned)(failures > 6 ? 60 : failures));
	}
	rules_leave();
	return -1;
}
#endif

/*
 * What a device says about itself when it asks for an address: its class
 * (option 60, "MSFT 5.0", "android-dhcp-14") and the list of what it wants to
 * know (option 55). Sorts devices for policies, see devicetype.py.
 */
#define MAX_DHCP 4096
struct dhcp_entry {
	uint8_t mac[6];
	char class[64], params[128];
	time_t seen;
};
static struct dhcp_entry *dhcp;
static int num_dhcp;

static void
dhcp_seen(const uint8_t *ip, size_t len, time_t now)
{
	const uint8_t *p, *end;
	struct dhcp_entry found, *e = NULL;
	size_t hl, i, n = 0, udp;
	int kind = 0;

	if (len < 28 || (ip[0] >> 4) != 4 || ip[9] != 17 || (ip[6] & 0x1f) || ip[7])
		return;
	hl = (size_t)(ip[0] & 15) * 4;
	if (hl < 20 || len < hl + 8 || ((ip[hl + 2] << 8) | ip[hl + 3]) != 67)
		return;
	udp = (size_t)((ip[hl + 4] << 8) | ip[hl + 5]);
	if (udp < 8 + 240 || len < hl + udp)
		return;
	p = ip + hl + 8;
	end = ip + hl + udp;
	/* a question of an Ethernet device itself, a relay would show the wrong side */
	if (p[0] != 1 || p[1] != 1 || p[2] != 6 || (p[28] & 1) || memcmp(p + 236, "\x63\x82\x53\x63", 4) != 0)
		return;
	memset(&found, 0, sizeof(found));
	memcpy(found.mac, p + 28, 6);
	for (p += 240; p < end && *p != 255;) {
		if (*p == 0) {
			p++;
			continue;
		}
		if (p + 2 > end || p + 2 + p[1] > end)
			return;
		if (*p == 53 && p[1] == 1)
			kind = p[2];
		for (i = 0; *p == 60 && i < p[1] && i < sizeof(found.class) - 1; i++)
			found.class[i] = p[2 + i] >= 32 && p[2 + i] < 127 ? (char)p[2 + i] : ' ';
		for (i = 0; *p == 55 && i < p[1] && n < sizeof(found.params) - 5; i++)
			n += (size_t)snprintf(found.params + n, sizeof(found.params) - n, "%s%d", n ? "," : "", p[2 + i]);
		p += 2 + p[1];
	}
	/* discover and request, nothing else has the whole list */
	if ((kind != 1 && kind != 3) || (found.class[0] == '\0' && found.params[0] == '\0'))
		return;
	found.seen = now;
	if (dhcp == NULL && (dhcp = calloc(MAX_DHCP, sizeof(*dhcp))) == NULL)
		return;
	for (i = 0; i < (size_t)num_dhcp; i++) {
		if (memcmp(dhcp[i].mac, found.mac, 6) == 0) {
			e = &dhcp[i];
			break;
		}
		if (e == NULL || dhcp[i].seen < e->seen)
			e = &dhcp[i];
	}
	if (i == (size_t)num_dhcp && num_dhcp < MAX_DHCP)
		e = &dhcp[num_dhcp++];
	/* the oldest makes room when somebody invents devices */
	*e = found;
	if (dry_run)
		printf("DHCP %02x:%02x:%02x:%02x:%02x:%02x [%s] [%s]\n", found.mac[0], found.mac[1], found.mac[2], found.mac[3],
		    found.mac[4], found.mac[5], found.class, found.params);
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
	if (simulate) {
		if (!inline_verdict(data + off, hdr->caplen - off, time_ms, 1)) {
			uint8_t out[60];
			size_t i, n = build_reset(data + off, hdr->caplen - off, out);

			printf("DROP ");
			for (i = 0; i < n; i++)
				printf("%02x", out[i]);
			printf("\n");
		}
		return;
	}
	dhcp_seen(data + off, hdr->caplen - off, hdr->ts.tv_sec);
	process_ip(&watched, data + off, hdr->caplen - off, time_ms);
}

/*
 * Does the recognition itself work? A handshake of BitTorrent between two addresses that are reserved for
 * documentation goes the same way as every packet of an interface. It is not counted, and nothing is sent.
 */
static void
probe(time_t now)
{
	static const char hello[] = "\x13" "BitTorrent protocol" "\0\0\0\0\0\0\0\0" "bergfried-check-0000" "-BF0000-000000000000";
	uint8_t packet[40 + sizeof(hello) - 1];
	struct flows own;
	uint32_t s;
	int i;

	memset(&own, 0, sizeof(own));
	probing = 1;
	probe_hit = 0;
	for (i = 0; i < 2; i++) {
		size_t payload = i ? sizeof(hello) - 1 : 0, len = 40 + payload;

		memset(packet, 0, sizeof(packet));
		packet[0] = 0x45;
		packet[2] = (uint8_t)(len >> 8);
		packet[3] = (uint8_t)len;
		packet[8] = 64;
		packet[9] = 6;
		memcpy(packet + 12, "\xc0\x00\x02\x01", 4);	/* 192.0.2.1 */
		memcpy(packet + 16, "\xc6\x33\x64\x01", 4);	/* 198.51.100.1 */
		s = sum(packet, 20, 0);
		store_sum(packet + 10, s);
		packet[20] = 0xc0;
		packet[22] = 0x1a;
		packet[23] = 0xe1;			/* 6881 */
		packet[27] = (uint8_t)(1 + i);
		packet[32] = 0x50;
		packet[33] = i ? 0x18 : 0x02;
		packet[34] = 0x20;
		memcpy(packet + 40, hello, payload);
		process_ip(&own, packet, len, (uint64_t)now * 1000);
	}
	expire_flows(&own, now + 2 * FLOW_IDLE_SECS + 100000000);
	probing = 0;
	if (probe_hit)
		probe_good = now;
}

static const char *
inlined_json(void)
{
	static char buf[160];

	if (!inline_port)
		return "null";
	snprintf(buf, sizeof(buf), "{\"packets\": %lu, \"dropped\": %lu, \"failed\": %lu, \"active_flows\": %lu}",
	    (unsigned long)inline_packets, (unsigned long)inline_dropped, (unsigned long)inline_failed, inlined.count);
	return buf;
}

static void
save_stats(const char *text, size_t len)
{
	char tmp[600];
	FILE *fp;
	int good;

	snprintf(tmp, sizeof(tmp), "%s.tmp", stats_file);
	fp = fopen(tmp, "w");
	if (fp == NULL)
		return;
	good = fwrite(text, 1, len, fp) == len;
	if (fclose(fp) == 0 && good)
		rename(tmp, stats_file);
}

static void
write_stats(time_t now)
{
	char *text = NULL;
	size_t len = 0;
	FILE *fp;
	struct stat_entry *e;
	int i, first = 1;

	if (stats_file[0] == '\0' || dry_run)
		return;
	fp = open_memstream(&text, &len);
	if (fp == NULL)
		return;
	fprintf(fp, "{\"started\": %ld, \"updated\": %ld, \"license\": \"%s\", \"flows\": %lu, \"active_flows\": %lu, "
	    "\"blocked\": %lu, \"inline\": %s, \"rules\": {", (long)started, (long)now, license_full ? "full" : "lgpl",
	    (unsigned long)total_flows, watched.count, (unsigned long)total_blocked, inlined_json());
	for (i = 0; i < num_rules; i++) {
		fprintf(fp, "%s", i ? ", " : "");
		json_string(fp, rules[i].table);
		fprintf(fp, ": %lu", (unsigned long)rules[i].hits);
	}
	fprintf(fp, "}, \"probe\": %ld, \"interfaces\": [", (long)probe_good);
	for (i = 0; i < num_interfaces; i++) {
		fprintf(fp, "%s{\"name\": ", i ? ", " : "");
		json_string(fp, interfaces[i]);
		fprintf(fp, ", \"open\": %s, \"packets\": %lu}", captures[i].handle != NULL ? "true" : "false", (unsigned long)captures[i].packets);
	}
	fprintf(fp, "], \"clients\": [");
	for (e = stats; e != NULL; e = e->next) {
		fprintf(fp, "%s{\"client\": ", first ? "" : ", ");
		json_string(fp, e->client);
		fprintf(fp, ", \"protocol\": ");
		json_string(fp, e->proto);
		fprintf(fp, ", \"flows\": %lu, \"blocked\": %lu}", (unsigned long)e->flows, (unsigned long)e->blocked);
		first = 0;
	}
	fprintf(fp, "], \"dhcp\": [");
	for (i = 0; i < num_dhcp; i++) {
		const uint8_t *m = dhcp[i].mac;

		fprintf(fp, "%s{\"mac\": \"%02x:%02x:%02x:%02x:%02x:%02x\", \"class\": ", i ? ", " : "", m[0], m[1], m[2], m[3], m[4], m[5]);
		json_string(fp, dhcp[i].class);
		fprintf(fp, ", \"params\": \"%s\"}", dhcp[i].params);
	}
	fprintf(fp, "]}\n");
	if (fclose(fp) == 0 && helper < 0) {
		save_stats(text, len);
	} else if (helper >= 0) {
		struct request q;
		size_t at;

		memset(&q, 0, offsetof(struct request, text));
		for (at = 0; at < len; at += sizeof(q.text)) {
			q.kind = 's';
			ask(&q, text + at, len - at < sizeof(q.text) ? len - at : sizeof(q.text));
		}
		q.kind = 'w';
		ask(&q, "", 0);
	}
	free(text);
}

static void
expire_tables(void)
{
	char secs[16];
	int i;

	if (helper >= 0) {
		struct request q;

		memset(&q, 0, offsetof(struct request, text));
		q.kind = 'x';
		ask(&q, "", 0);
		return;
	}
	snprintf(secs, sizeof(secs), "%d", expire_secs);
	for (i = 0; i < num_rules; i++) {
		char *argv[] = {PFCTL, "-t", rules[i].table, "-T", "expire", secs, NULL};

		run(argv);
	}
}

/*
 * The helper: has all rights, never sees a packet and does nothing but this
 * list. It takes the number of a rule instead of names, and refuses what the
 * inspection would not do either: own networks, rules that only report.
 */
static void
serve(int fd, pid_t owner)
{
	static struct request q;
	char *buf = malloc(MAX_STATS), text[sizeof(q.text) + 1];
	size_t have = 0;

	signal(SIGTERM, SIG_IGN);
	signal(SIGINT, SIG_IGN);
	signal(SIGHUP, SIG_IGN);
	/* a length that cannot be is the end: nothing after it could be trusted */
	while (recv(fd, &q, offsetof(struct request, text), MSG_WAITALL) == (ssize_t)offsetof(struct request, text) &&
	    q.len <= sizeof(q.text) && (q.len == 0 || recv(fd, q.text, q.len, MSG_WAITALL) == (ssize_t)q.len)) {
		int known_rule;

		known_rule = q.rule >= 0 && q.rule < num_rules && (q.local.family == AF_INET || q.local.family == AF_INET6) &&
		    (q.remote.family == AF_INET || q.remote.family == AF_INET6);
		memcpy(text, q.text, q.len);
		text[q.len] = '\0';
		switch (q.kind) {
		case 'b':
			if (known_rule && rules[q.rule].watch != WATCH_ONLY && !excluded(&q.remote))
				block(q.rule, &q.local, &q.remote);
			break;
		case 'e':
			if (known_rule)
				write_event(q.rule, text, &q.local, &q.remote);
			break;
		case 'x':
			expire_tables();
			break;
		case 's':
			if (buf != NULL && have + q.len <= MAX_STATS) {
				memcpy(buf + have, q.text, q.len);
				have += q.len;
			} else {
				have = MAX_STATS + 1;
			}
			break;
		case 'w':
			if (have > 0 && have <= MAX_STATS)
				save_stats(buf, have);
			have = 0;
			break;
		case 'l':
			logmsg(q.rule & LOG_PRIMASK, "%s", text);
			break;
		}
	}
#ifdef __FreeBSD__
	/* the guard does this, unless it is gone, too */
	if (inline_port && kill(owner, 0) != 0)
		rules_pause();
#else
	(void)owner;
#endif
	_exit(0);
}

/* from here on nothing that comes from outside meets any rights */
static int
give_up_rights(int beat, int divert)
{
	struct rlimit none = {0, 0};
	int fd[2], size = 1024 * 1024, i;
	pid_t pid, owner = getppid();

	if (getuid() != 0)
		return 0;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0)
		return -1;
	setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
	setsockopt(fd[1], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		close(fd[0]);
		if (beat >= 0)
			close(beat);
		if (divert >= 0)
			close(divert);
		for (i = 0; i < num_interfaces; i++)
			if (captures[i].handle != NULL)
				close(pcap_get_selectable_fd(captures[i].handle));
#ifdef __FreeBSD__
		setproctitle("helper");
#endif
		serve(fd[1], owner);
	}
	close(fd[1]);
	fcntl(fd[0], F_SETFD, FD_CLOEXEC);
	if (chroot(EMPTY) != 0 || chdir("/") != 0)
		logmsg(LOG_WARNING, "chroot %s: %s", EMPTY, strerror(errno));
	if (setgroups(0, NULL) != 0 || setgid(NO_RIGHTS) != 0 || setuid(NO_RIGHTS) != 0 || setuid(0) == 0 ||
	    setrlimit(RLIMIT_NPROC, &none) != 0 || setrlimit(RLIMIT_FSIZE, &none) != 0) {
		logmsg(LOG_ERR, "unable to give up the rights: %s", strerror(errno));
		return -1;
	}
	helper = fd[0];
#ifdef __FreeBSD__
	setproctitle("inspection");
#endif
	return 0;
}

/* is the interface there and up? needs no rights */
static int
present(const char *name)
{
	struct ifreq ifr;
	int fd = socket(AF_INET, SOCK_DGRAM, 0), up = 0;

	if (fd < 0)
		return 0;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0)
		up = (ifr.ifr_flags & IFF_UP) != 0;
	close(fd);
	return up;
}

static void
open_capture(int i, time_t now)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t *p;

	captures[i].tried = now;
	captures[i].gone = !present(interfaces[i]);
	p = pcap_create(interfaces[i], errbuf);
	if (p == NULL)
		return;
	pcap_set_snaplen(p, 2048);
	pcap_set_promisc(p, 0);
	pcap_set_timeout(p, 200);
	pcap_set_immediate_mode(p, 1);
	pcap_set_buffer_size(p, 8 * 1024 * 1024);
	if (pcap_activate(p) < 0) {
		if (now - started < 5)
			logmsg(LOG_ERR, "%s: %s", interfaces[i], pcap_geterr(p));
		pcap_close(p);
		return;
	}
	pcap_setnonblock(p, 1, errbuf);
	captures[i].handle = p;
	captures[i].dlt = pcap_datalink(p);
	news = 1;
	logmsg(LOG_NOTICE, "watching %s", interfaces[i]);
}

static void
close_capture(int i, time_t now)
{
	logmsg(LOG_ERR, "%s: %s, waiting for it to come back", interfaces[i], pcap_geterr(captures[i].handle));
	pcap_close(captures[i].handle);
	captures[i].handle = NULL;
	captures[i].gone = !present(interfaces[i]);
	captures[i].tried = now;
	news = 1;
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
	fprintf(stderr, "usage: bergfried-dpid -c config [-d] | -c config -r file.pcap [-n] [-i] | -l [lgpl|full]\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	const char *config = NULL, *readfile = NULL;
	char errbuf[PCAP_ERRBUF_SIZE];
	struct pollfd pfds[MAX_INTERFACES + 1];
	time_t last_expire = 0, last_stats = 0, last_tables = 0, last_beat = 0, last_probe = 0;
	int ch, i, opened = 0, divert = -1, beat = -1;

	while ((ch = getopt(argc, argv, "c:dr:nil")) != -1) {
		switch (ch) {
		case 'c': config = optarg; break;
		case 'd': foreground = 1; break;
		case 'r': readfile = optarg; break;
		case 'n': dry_run = 1; break;
		case 'i': simulate = 1; break;
		case 'l':
			return list_protocols(optind < argc && strcmp(argv[optind], "full") == 0);
		default: usage();
		}
	}
	if (config == NULL || load_config(config) != 0)
		usage();
	openlog("bergfried-dpid", LOG_PID, LOG_DAEMON);
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	signal(SIGHUP, on_signal);
	signal(SIGPIPE, SIG_IGN);
#ifdef __FreeBSD__
	if (inline_port && readfile == NULL) {
		beat = guard(config);
		if (beat < 0)
			return 0;
	}
#endif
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
		expire_flows(simulate ? &inlined : &watched, time(NULL) + 2 * FLOW_IDLE_SECS + 100000000);
		probe(started);
		printf("PROBE %s\n", probe_good ? "ok" : "failed");
		printf("TOTAL flows=%lu blocked=%lu\n", (unsigned long)total_flows, (unsigned long)total_blocked);
		ndpi_exit_detection_module(ndpi);
		return 0;
	}

	for (i = 0; i < num_interfaces; i++) {
		open_capture(i, started);
		opened += captures[i].handle != NULL;
	}
	pfds[num_interfaces].fd = -1;
	pfds[num_interfaces].events = POLLIN;
	pfds[num_interfaces].revents = 0;
#ifdef __FreeBSD__
	if (inline_port) {
		divert = open_divert(inline_port);
		if (divert < 0) {
			logmsg(LOG_ERR, "inline: %s", strerror(errno));
			return 1;
		}
		pfds[num_interfaces].fd = divert;
	}
#endif
	if (opened == 0) {
		logmsg(LOG_ERR, "no interface could be opened");
		return 1;
	}
	if (give_up_rights(beat, divert) != 0)
		return 1;
	logmsg(LOG_NOTICE, "started with %d rules, nDPI %s, license %s", num_rules, ndpi_revision(),
	    license_full ? "full (not-for-profit)" : "LGPL only");

	while (running) {
		time_t now = time(NULL);

		for (i = 0; i < num_interfaces; i++) {
			if (captures[i].handle == NULL && now - captures[i].tried >= (helper >= 0 ? 2 : 10)) {
				if (helper < 0) {
					open_capture(i, now);
				} else if (!present(interfaces[i])) {
					captures[i].gone = 1;
				} else if (captures[i].gone) {
					/* only root opens it, and there is no way back: start again */
					logmsg(LOG_NOTICE, "%s is back, starting again", interfaces[i]);
					running = 0;
				}
				captures[i].tried = now;
			}
			/* poll() ignores negative ones */
			pfds[i].fd = captures[i].handle != NULL ? pcap_get_selectable_fd(captures[i].handle) : -1;
			pfds[i].events = POLLIN;
			pfds[i].revents = 0;
		}
		if (poll(pfds, (nfds_t)num_interfaces + 1, pending_head != pending_tail ? 100 : 1000) > 0) {
#ifdef __FreeBSD__
			if (pfds[num_interfaces].revents & POLLIN)
				read_divert(divert);
#endif
			for (i = 0; i < num_interfaces; i++) {
				int n;

				if (captures[i].handle == NULL || pfds[i].revents == 0)
					continue;
				n = pcap_dispatch(captures[i].handle, 512, on_packet, (u_char *)&captures[i].dlt);
				if (n > 0)
					captures[i].packets += (uint64_t)n;
				else if (n < 0 || (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0)
					close_capture(i, now);
			}
		}
		now = time(NULL);
		if (inline_port)
			settle(now_ms());
		if (beat >= 0 && now != last_beat) {
			/* the guard diverts packets to us only while it hears this */
			(void)!write(beat, ".", 1);
			last_beat = now;
		}
		if (reload) {
			reload = 0;
			memset(recent, 0, sizeof(recent));
			if (helper >= 0) {
				logmsg(LOG_NOTICE, "configuration changed, starting again");
				running = 0;
			} else if (load_config(config) == 0)
				logmsg(LOG_NOTICE, "configuration reloaded, %d rules", num_rules);
		}
		if (now - last_expire >= 10) {
			expire_flows(&watched, now);
			expire_flows(&inlined, now);
			last_expire = now;
		}
		if (now - last_probe >= 30) {
			probe(now);
			last_probe = now;
		}
		if (news || now - last_stats >= 30) {
			news = 0;
			write_stats(now);
			last_stats = now;
		}
		if (now - last_tables >= 300) {
			expire_tables();
			last_tables = now;
		}
	}
	(void)divert;
#ifdef __FreeBSD__
	/* normally the guard does this, unless it is gone */
	if (beat >= 0 && helper < 0)
		rules_pause();
#endif
	write_stats(time(NULL));
	for (i = 0; i < num_interfaces; i++)
		if (captures[i].handle != NULL)
			pcap_close(captures[i].handle);
	ndpi_exit_detection_module(ndpi);
	logmsg(LOG_NOTICE, "stopped");
	return 0;
}
