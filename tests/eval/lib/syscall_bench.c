// SPDX-License-Identifier: GPL-2.0
/*
 * Syscall microbenchmark for the host-monitoring overhead experiment.
 * Each operation hits exactly one of iotgwd's tracepoints, on the path a
 * normal (non-malicious) program takes, so it measures the cost the gateway
 * adds to ordinary work:
 *
 *   open     openat()+close() of a file that is NOT watched (in-kernel
 *            hash lookup, no event)
 *   exec     fork()+execve(/bin/true)+wait (every exec becomes an event)
 *   connect  connect() of a UDP socket to a non-loopback address (event,
 *            no packet is sent)
 *   setuid   setuid(own uid) by a non-root user (filtered in kernel)
 *
 * Usage: syscall_bench OP ITERATIONS   -> prints ns per operation
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1e9 + ts.tv_nsec;
}

static void op_open(void)
{
	int fd = open("/etc/hostname", O_RDONLY);

	if (fd >= 0)
		close(fd);
}

static void op_exec(void)
{
	pid_t pid = fork();

	if (pid == 0) {
		execl("/bin/true", "true", (char *)NULL);
		_exit(127);
	}
	if (pid > 0)
		waitpid(pid, NULL, 0);
}

static int udp_fd = -1;
static struct sockaddr_in udp_dst;

static void op_connect(void)
{
	(void)connect(udp_fd, (struct sockaddr *)&udp_dst, sizeof(udp_dst)); /* result irrelevant */
}

static void op_setuid(void)
{
	if (setuid(getuid()))
		perror("setuid");
}

int main(int argc, char **argv)
{
	void (*fn)(void) = NULL;
	long n;

	if (argc != 3) {
		fprintf(stderr, "usage: %s open|exec|connect|setuid ITERATIONS\n", argv[0]);
		return 2;
	}
	n = atol(argv[2]);
	if (!strcmp(argv[1], "open"))
		fn = op_open;
	else if (!strcmp(argv[1], "exec"))
		fn = op_exec;
	else if (!strcmp(argv[1], "connect")) {
		udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
		udp_dst.sin_family = AF_INET;
		udp_dst.sin_port = htons(9);
		inet_pton(AF_INET, "192.0.2.10", &udp_dst.sin_addr); /* TEST-NET-1 */
		fn = op_connect;
	} else if (!strcmp(argv[1], "setuid"))
		fn = op_setuid;
	if (!fn || n <= 0) {
		fprintf(stderr, "bad arguments\n");
		return 2;
	}

	for (long i = 0; i < n / 10 + 1; i++) /* warm-up */
		fn();
	double t0 = now_ns();
	for (long i = 0; i < n; i++)
		fn();
	printf("%.1f\n", (now_ns() - t0) / n);
	return 0;
}
