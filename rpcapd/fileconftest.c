/*
 * Copyright (c) 2026 The Tcpdump Group
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its
 * contributors may be used to endorse or promote products derived from
 * this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <config.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config_params.h"
#include "fileconf.h"
#include "log.h"

char hostlist[MAX_HOST_LIST + 1];
struct active_pars activelist[MAX_ACTIVE_LIST];
int nullAuthAllowed;
char loadfile[MAX_LINE + 1];

static unsigned int error_count;

void
rpcapd_log_set(int log_to_systemlog, int log_debug)
{
	(void)log_to_systemlog;
	(void)log_debug;
}

void
rpcapd_log(log_priority priority, const char *message, ...)
{
	(void)message;
	if (priority == LOGPRIO_ERROR)
		error_count++;
}

static int
write_file(const char *path, const char *data, size_t len)
{
	FILE *fp = fopen(path, "wb");
	if (fp == NULL) {
		perror("fopen");
		return -1;
	}
	if (len > 0 && fwrite(data, 1, len, fp) != len) {
		perror("fwrite");
		fclose(fp);
		return -1;
	}
	if (fclose(fp) != 0) {
		perror("fclose");
		return -1;
	}
	return 0;
}

static void
reset_state(const char *path)
{
	memset(hostlist, 0, sizeof(hostlist));
	memset(activelist, 0, sizeof(activelist));
	nullAuthAllowed = 0;
	error_count = 0;
	snprintf(loadfile, sizeof(loadfile), "%s", path);
}

static int
test_leading_nul_short_line(const char *path)
{
	static const char cfg[] =
	    "\0\n"
	    "PassiveClient = 127.0.0.1\n"
	    "NullAuthPermit = YES\n";

	if (write_file(path, cfg, sizeof(cfg) - 1) != 0)
		return -1;
	reset_state(path);
	fileconf_read();

	if (error_count != 1) {
		fprintf(stderr, "FAIL: test_leading_nul_short_line: expected 1 error, got %u\n",
		    error_count);
		return -1;
	}
	if (strcmp(hostlist, "127.0.0.1") != 0) {
		fprintf(stderr, "FAIL: test_leading_nul_short_line: unexpected hostlist '%s'\n",
		    hostlist);
		return -1;
	}
	if (nullAuthAllowed != 1) {
		fprintf(stderr, "FAIL: test_leading_nul_short_line: expected nullAuthAllowed=1, got %d\n",
		    nullAuthAllowed);
		return -1;
	}
	return 0;
}

static int
test_leading_nul_overlong_line(const char *path)
{
	static const char tail[] = "\nPassiveClient = 192.0.2.1\n";
	size_t long_len = MAX_LINE + 512;
	size_t total_len = 1 + long_len + (sizeof(tail) - 1);
	char *buf = malloc(total_len);
	if (buf == NULL) {
		perror("malloc");
		return -1;
	}

	buf[0] = '\0';
	memset(buf + 1, 'A', long_len);
	memcpy(buf + 1 + long_len, tail, sizeof(tail) - 1);

	if (write_file(path, buf, total_len) != 0) {
		free(buf);
		return -1;
	}
	free(buf);

	reset_state(path);
	fileconf_read();

	if (error_count != 1) {
		fprintf(stderr, "FAIL: test_leading_nul_overlong_line: expected 1 error, got %u\n",
		    error_count);
		return -1;
	}
	if (strcmp(hostlist, "192.0.2.1") != 0) {
		fprintf(stderr, "FAIL: test_leading_nul_overlong_line: unexpected hostlist '%s'\n",
		    hostlist);
		return -1;
	}
	return 0;
}

static int
test_embedded_nul_mid_line(const char *path)
{
	static const char cfg[] =
	    "NullAuthPermit = YES\0ignored\n"
	    "PassiveClient = 198.51.100.1\n";

	if (write_file(path, cfg, sizeof(cfg) - 1) != 0)
		return -1;
	reset_state(path);
	fileconf_read();

	if (error_count != 1) {
		fprintf(stderr, "FAIL: test_embedded_nul_mid_line: expected 1 error, got %u\n",
		    error_count);
		return -1;
	}
	if (nullAuthAllowed != 0) {
		fprintf(stderr, "FAIL: test_embedded_nul_mid_line: expected nullAuthAllowed=0, got %d\n",
		    nullAuthAllowed);
		return -1;
	}
	if (strcmp(hostlist, "198.51.100.1") != 0) {
		fprintf(stderr, "FAIL: test_embedded_nul_mid_line: unexpected hostlist '%s'\n",
		    hostlist);
		return -1;
	}
	return 0;
}

static int
test_leading_nul_at_eof(const char *path)
{
	static const char cfg[] = "\0";

	if (write_file(path, cfg, 1) != 0)
		return -1;
	reset_state(path);
	fileconf_read();

	if (error_count != 1) {
		fprintf(stderr, "FAIL: test_leading_nul_at_eof: expected 1 error, got %u\n",
		    error_count);
		return -1;
	}
	return 0;
}

int
main(void)
{
	const char *path = "fileconftest.tmp";
	int failed = 0;

	if (test_leading_nul_short_line(path) != 0)
		failed = 1;
	if (test_leading_nul_overlong_line(path) != 0)
		failed = 1;
	if (test_embedded_nul_mid_line(path) != 0)
		failed = 1;
	if (test_leading_nul_at_eof(path) != 0)
		failed = 1;

	remove(path);

	if (failed)
		return EXIT_FAILURE;

	printf("All fileconf_read() tests passed.\n");
	return EXIT_SUCCESS;
}
