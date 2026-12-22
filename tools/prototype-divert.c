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
#include <unistd.h>

static volatile sig_atomic_t stop;
static void on_signal(int s) { (void)s; stop = 1; }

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
			continue;
		}
		if (sendto(s, buf, (size_t)n, 0, (struct sockaddr *)&from, len) < 0)
			failed++;
	}
	printf("packets %lu, dropped %lu, failed %lu\n", packets, dropped, failed);
	return 0;
}
