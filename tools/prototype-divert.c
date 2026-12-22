/*
 * Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 *
 * Prototype: hands every packet of a divert socket back, except those that
 * contain a word. What does it cost, and what happens without us?
 */
#include <sys/param.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <stdint.h>
#include <unistd.h>

static volatile sig_atomic_t stop;
static void on_signal(int s) { (void)s; stop = 1; }

static uint32_t
sum(const uint8_t *p, size_t n, uint32_t s)
{
	for (; n > 1; n -= 2, p += 2)
		s += (uint32_t)(p[0] << 8 | p[1]);
	return n ? s + (uint32_t)(p[0] << 8) : s;
}

static void
store(uint8_t *p, uint32_t s)
{
	s = (s >> 16) + (s & 0xffff);
	s = ~(s + (s >> 16)) & 0xffff;
	p[0] = (uint8_t)(s >> 8);
	p[1] = (uint8_t)s;
}

/* tells the sender of a dropped TCP packet that the connection is over */
static void
reset(int s, const uint8_t *ip)
{
	uint8_t out[40] = { 0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6 };
	size_t h = (size_t)(ip[0] & 15) * 4;
	const uint8_t *t = ip + h;
	uint32_t seq, len = (uint32_t)(ip[2] << 8 | ip[3]) - (uint32_t)h - (uint32_t)(t[12] >> 4) * 4;
	struct sockaddr_in to = { .sin_family = AF_INET, .sin_len = sizeof(to), .sin_port = 200 };

	memcpy(out + 12, ip + 16, 4); memcpy(out + 16, ip + 12, 4);
	memcpy(out + 20, t + 2, 2); memcpy(out + 22, t, 2);
	memcpy(out + 24, t + 8, 4);
	memcpy(&seq, t + 4, 4); seq = htonl(ntohl(seq) + len); memcpy(out + 28, &seq, 4);
	out[32] = 0x50; out[33] = 0x14;
	store(out + 10, sum(out, 20, 0));
	store(out + 36, sum(out + 12, 28, 6 + 20));
	if (sendto(s, out, 40, 0, (struct sockaddr *)&to, sizeof(to)) < 0)
		warn("reset");
}

int
main(int argc, char **argv)
{
	static char buf[65536];
	struct sockaddr_in sin = { .sin_family = AF_INET, .sin_len = sizeof(sin) };
	unsigned long packets = 0, dropped = 0, failed = 0;
	int size = 4 * 1024 * 1024;
	int s = socket(PF_DIVERT, SOCK_RAW, 0);
	struct sigaction sa = { .sa_handler = on_signal };

	if (s < 0)
		err(1, "socket");
	sigaction(SIGTERM, &sa, NULL);
	setsockopt(s, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	sin.sin_port = htons(atoi(argv[1]));
	if (bind(s, (struct sockaddr *)&sin, sizeof(sin)) < 0)
		err(1, "bind");
	while (!stop) {
		struct sockaddr_in from;
		socklen_t len = sizeof(from);
		ssize_t n = recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&from, &len);

		if (n <= 0)
			continue;
		packets++;
		if (argc > 2 && memmem(buf, (size_t)n, argv[2], strlen(argv[2])) != NULL) {
			dropped++;
			reset(s, (uint8_t *)buf);
			continue;
		}
		/* pf has allowed it already and would send it round in circles: go on as an outgoing packet */
		if (from.sin_addr.s_addr != INADDR_ANY) {
			uint32_t c = (uint32_t)((uint8_t)buf[10] << 8 | (uint8_t)buf[11]) + 0x100;

			from.sin_addr.s_addr = INADDR_ANY;
			buf[8]--;
			c = (c >> 16) + (c & 0xffff);
			buf[10] = (char)(c >> 8);
			buf[11] = (char)c;
		}
		if (sendto(s, buf, (size_t)n, 0, (struct sockaddr *)&from, len) < 0)
			failed++;
	}
	printf("packets %lu, dropped %lu, failed %lu\n", packets, dropped, failed);
	return 0;
}
