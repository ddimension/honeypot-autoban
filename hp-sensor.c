// SPDX-License-Identifier: GPL-2.0-only
/*
 * hp-sensor - minimal honeypot connect sensor
 *
 * Listens on decoy TCP ports and closes every connection at once, without
 * reading a byte from it. Each one is logged as JSON to stdout and reported to
 * the central ban service (POST, header X-HP-Token).
 *
 * Configuration: KEY=VALUE lines in the files given as arguments. A later file
 * wins, but HP_LOCAL_NETS adds up.
 *
 *   HP_PORTS       comma-separated decoy ports, e.g. "23,445,22:10022".
 *                  "22:10022" listens on 10022 and reports 22, for a port that
 *                  the firewall redirects because a real service has it here.
 *   HP_SITE        site name (letters, digits, ".", "_", "-")
 *   HP_BAND_URL    where hits are reported; empty: only log them
 *   HP_BAND_TOKEN  shared token
 *   HP_CA_FILE     CA for an https URL, instead of the system's
 *   HP_NO_VALIDATE 1: accept any certificate
 *   HP_LOCAL_NETS  comma-separated own networks, reported so that the ban
 *                  service never bans them; without HP_PORTS only this is done
 *
 * libcurl's multi interface is the event loop, for the listeners as well.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <curl/curl.h>

#define MAX_LISTENERS	128
#define MAX_QUEUE	256	/* hits waiting for the ban service */
#define ACCEPT_BATCH	32	/* connections per port before others get a turn */
#define HTTP_TIMEOUT	5000L	/* ms for a whole report */
#define RETRY_DELAY	10000	/* ms after a failed report */
#define LOCAL_INTERVAL	600000	/* ms between two reports of the own networks */

struct hit {
	char ip[INET6_ADDRSTRLEN];
	char ts[24];
	int port;
};

/* Element i of both belongs together; the last fd is the signalfd. */
static struct curl_waitfd fds[MAX_LISTENERS + 1];
static int ports[MAX_LISTENERS];	/* as the attacker sees them */
static int n_listeners;

static struct hit queue[MAX_QUEUE];
static int q_head, q_len;

static char *cfg_ports = "", *cfg_site = "unknown", *cfg_url = "";
static char *cfg_token = "", *cfg_ca = "", *cfg_no_validate = "0";
static char *cfg_local = "";

static CURLM *multi;
static CURL *easy;
static char *body;		/* of the report in flight, NULL if there is none */
static char curl_err[CURL_ERROR_SIZE];
static bool failing, local_due, sending_local;
static long long next_report, next_local;	/* ms, now_ms() */

static long long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

/* Only strings without quotes and backslashes are logged: no escaping. */
static void __attribute__((format(printf, 1, 2))) event(const char *fmt, ...)
{
	va_list ap;

	fputs("{\"event\":", stdout);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	puts("}");
}

static void report_result(bool retry, const char *error)
{
	if (error && !failing)
		event("\"report_error\",\"error\":\"%s\",\"retry\":%s", error,
		      retry ? "true" : "false");
	else if (!error && failing)
		event("\"report_ok\",\"queued\":%d", q_len);
	failing = !!error;

	if (retry) {
		next_report = now_ms() + RETRY_DELAY;
	} else if (sending_local) {
		local_due = false;
	} else {
		q_head = (q_head + 1) % MAX_QUEUE;
		q_len--;
	}
}

/* {"site":"...","local_nets":["...","..."]} */
static char *local_body(void)
{
	size_t size = 3 * strlen(cfg_local) + strlen(cfg_site) + 64;
	char *buf = malloc(size), *p = buf;
	const char *s;

	if (!buf)
		return NULL;
	p += sprintf(p, "{\"site\":\"%s\",\"local_nets\":[\"", cfg_site);
	for (s = cfg_local; *s; s++) {
		if (*s == ',') {
			memcpy(p, "\",\"", 3);
			p += 3;
		} else {
			*p++ = *s;
		}
	}
	strcpy(p, "\"]}");
	return buf;
}

static char *hit_body(const struct hit *h)
{
	char *buf;

	if (asprintf(&buf, "{\"src_ip\":\"%s\",\"dport\":%d,\"site\":\"%s\",\"ts\":\"%s\"}",
		     h->ip, h->port, cfg_site, h->ts) < 0)
		return NULL;
	return buf;
}

static void report_start(void)
{
	if (body || (!q_len && !local_due) || now_ms() < next_report)
		return;

	/* Own networks first: a hit behind them may come from one of them. */
	sending_local = local_due;
	body = sending_local ? local_body() : hit_body(&queue[q_head]);
	if (!body) {
		report_result(true, "out of memory");
		return;
	}
	curl_err[0] = 0;
	curl_easy_setopt(easy, CURLOPT_POSTFIELDS, body);
	curl_multi_add_handle(multi, easy);
}

static void report_finish(CURLcode res)
{
	long status = 0;
	char err[128], *p;

	curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &status);
	curl_multi_remove_handle(multi, easy);
	free(body);
	body = NULL;

	if (res != CURLE_OK) {
		snprintf(err, sizeof(err), "%s", *curl_err ? curl_err : curl_easy_strerror(res));
		for (p = err; *p; p++)
			if (*p < ' ' || *p > '~' || *p == '"' || *p == '\\')
				*p = ' ';
		report_result(true, err);
	} else if (status == 200) {
		report_result(false, NULL);
	} else {
		snprintf(err, sizeof(err), "HTTP status %ld", status);
		/* Repeating a rejected report would only block the ones behind it. */
		report_result(status < 400 || status >= 500, err);
	}
}

static void enqueue(const struct hit *hit)
{
	int i;

	/* One pending report per source and port is enough. */
	for (i = 0; i < q_len; i++) {
		struct hit *h = &queue[(q_head + i) % MAX_QUEUE];

		if (h->port == hit->port && !strcmp(h->ip, hit->ip))
			return;
	}
	if (q_len == MAX_QUEUE) {
		event("\"report_dropped\",\"src_ip\":\"%s\"", hit->ip);
		return;
	}
	queue[(q_head + q_len++) % MAX_QUEUE] = *hit;
}

static void accept_hits(int lfd, int port)
{
	int i;

	for (i = 0; i < ACCEPT_BATCH; i++) {
		union {
			struct sockaddr sa;
			struct sockaddr_in in;
			struct sockaddr_in6 in6;
		} a;
		socklen_t alen = sizeof(a);
		struct hit hit = { .port = port };
		time_t now;
		int fd, sport;

		fd = accept4(lfd, &a.sa, &alen, SOCK_CLOEXEC);
		if (fd < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return;
			if (errno == EINTR || errno == ECONNABORTED)
				continue;
			event("\"accept_error\",\"port\":%d,\"error\":\"%s\"",
			      port, strerror(errno));
			usleep(100000);	/* do not spin while it lasts */
			return;
		}
		close(fd);

		if (a.sa.sa_family == AF_INET6) {
			inet_ntop(AF_INET6, &a.in6.sin6_addr, hit.ip, sizeof(hit.ip));
			sport = ntohs(a.in6.sin6_port);
		} else {
			inet_ntop(AF_INET, &a.in.sin_addr, hit.ip, sizeof(hit.ip));
			sport = ntohs(a.in.sin_port);
		}
		now = time(NULL);
		strftime(hit.ts, sizeof(hit.ts), "%Y-%m-%dT%H:%M:%SZ", gmtime(&now));

		event("\"hit\",\"src_ip\":\"%s\",\"src_port\":%d,\"dport\":%d,"
		      "\"site\":\"%s\",\"ts\":\"%s\"",
		      hit.ip, sport, hit.port, cfg_site, hit.ts);
		if (*cfg_url)
			enqueue(&hit);
	}
}

static void open_port(int family, int port, int listen_port)
{
	struct sockaddr_in6 in6 = { .sin6_family = AF_INET6, .sin6_port = htons(listen_port) };
	struct sockaddr_in in = { .sin_family = AF_INET, .sin_port = htons(listen_port) };
	bool v6 = family == AF_INET6;
	int fd, one = 1;

	if (n_listeners == MAX_LISTENERS) {
		event("\"bind_error\",\"port\":%d,\"error\":\"too many ports\"", port);
		return;
	}

	fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		goto error;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (v6)
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
	if (bind(fd, v6 ? (struct sockaddr *)&in6 : (struct sockaddr *)&in,
		 v6 ? sizeof(in6) : sizeof(in)) || listen(fd, 128))
		goto error;

	ports[n_listeners] = port;
	fds[n_listeners++] = (struct curl_waitfd){ .fd = fd, .events = CURL_WAIT_POLLIN };
	return;

error:
	event("\"bind_error\",\"port\":%d,\"listen\":%d,\"family\":\"%s\",\"error\":\"%s\"",
	      port, listen_port, v6 ? "v6" : "v4", strerror(errno));
	if (fd >= 0)
		close(fd);
}

/* Reads a port number and moves *s behind it; 0 if there is none. */
static int parse_port(char **s)
{
	unsigned long v;

	if (**s < '0' || **s > '9')
		return 0;
	v = strtoul(*s, s, 10);
	return v <= 65535 ? v : 0;
}

static void open_ports(void)
{
	char *tok, *save, *s;
	int n = 0;

	for (tok = strtok_r(cfg_ports, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save)) {
		int port, listen_port;

		n++;
		s = tok;
		port = listen_port = parse_port(&s);
		if (port && *s == ':') {
			s++;
			listen_port = parse_port(&s);
		}
		if (!port || !listen_port || *s) {
			event("\"bad_port\",\"entry\":%d", n);
			continue;
		}
		open_port(AF_INET, port, listen_port);
		open_port(AF_INET6, port, listen_port);
	}
}

static int load_config(const char *path)
{
	static const struct {
		const char *key;
		char **val;
	} keys[] = {
		{ "HP_PORTS", &cfg_ports },
		{ "HP_SITE", &cfg_site },
		{ "HP_BAND_URL", &cfg_url },
		{ "HP_BAND_TOKEN", &cfg_token },
		{ "HP_CA_FILE", &cfg_ca },
		{ "HP_NO_VALIDATE", &cfg_no_validate },
	};
	char *line = NULL, *val;
	size_t size = 0, i;
	FILE *f = fopen(path, "r");

	if (!f)
		return -1;
	while (getline(&line, &size, f) > 0) {
		line[strcspn(line, "\r\n")] = 0;
		val = strchr(line, '=');
		if (!val)
			continue;
		*val++ = 0;
		if (!*val)
			continue;
		if (!strcmp(line, "HP_LOCAL_NETS")) {
			if (asprintf(&cfg_local, "%s%s%s", cfg_local, *cfg_local ? "," : "", val) < 0)
				abort();
			continue;
		}
		for (i = 0; i < sizeof(keys) / sizeof(*keys); i++)
			if (!strcmp(line, keys[i].key) && !(*keys[i].val = strdup(val)))
				abort();
	}
	free(line);
	fclose(f);
	return 0;
}

static size_t discard(char *data, size_t size, size_t n, void *priv)
{
	(void)data;
	(void)priv;
	return size * n;
}

static const char *setup_curl(void)
{
	const char *const *proto = curl_version_info(CURLVERSION_NOW)->protocols;
	bool https = !strncmp(cfg_url, "https://", 8);
	struct curl_slist *headers;
	char *token;

	if (!https && strncmp(cfg_url, "http://", 7))
		return "the url must start with http:// or https://";
	while (https && *proto && strcmp(*proto, "https"))
		proto++;
	if (!*proto)
		return "this libcurl has no https";

	if (asprintf(&token, "X-HP-Token: %s", cfg_token) < 0)
		return "out of memory";
	headers = curl_slist_append(NULL, "Content-Type: application/json");
	headers = curl_slist_append(headers, token);
	easy = curl_easy_init();
	if (!easy || !headers)
		return "out of memory";

	curl_easy_setopt(easy, CURLOPT_URL, cfg_url);
	curl_easy_setopt(easy, CURLOPT_PROTOCOLS_STR, https ? "https" : "http");
	curl_easy_setopt(easy, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, HTTP_TIMEOUT);
	curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, discard);
	curl_easy_setopt(easy, CURLOPT_ERRORBUFFER, curl_err);
	if (https && !strcmp(cfg_no_validate, "1")) {
		curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 0L);
		curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 0L);
		event("\"warning\",\"error\":\"certificate validation is off\"");
	} else if (https && *cfg_ca) {
		if (access(cfg_ca, R_OK))
			return "cannot read the CA file";
		curl_easy_setopt(easy, CURLOPT_CAINFO, cfg_ca);
		curl_easy_setopt(easy, CURLOPT_CAPATH, NULL);
	}
	return NULL;
}

/* Milliseconds until something is due that no file descriptor announces. */
static int next_timeout(void)
{
	long long now = now_ms(), t = 60000;

	if (next_local && next_local - now < t)
		t = next_local - now;
	if (!body && (q_len || local_due) && next_report - now < t)
		t = next_report - now;
	return t > 0 ? t : 0;
}

static void run(void)
{
	int i, n;
	CURLMsg *msg;

	while (!fds[n_listeners].revents) {
		if (next_local && now_ms() >= next_local) {
			local_due = true;
			next_local = now_ms() + LOCAL_INTERVAL;
		}
		if (*cfg_url) {
			report_start();
			curl_multi_perform(multi, &n);
			while ((msg = curl_multi_info_read(multi, &n)))
				if (msg->msg == CURLMSG_DONE)
					report_finish(msg->data.result);
		}
		if (curl_multi_poll(multi, fds, n_listeners + 1, next_timeout(), NULL))
			usleep(100000);
		for (i = 0; i < n_listeners; i++)
			if (fds[i].revents)
				accept_hits(fds[i].fd, ports[i]);
	}
}

static int fatal(const char *error)
{
	event("\"fatal\",\"error\":\"%s\"", error);
	return 1;
}

int main(int argc, char **argv)
{
	const char *err;
	bool local_only;
	sigset_t sigs;
	int i;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc < 2)
		return fatal("usage: hp-sensor CONFIG...");
	for (i = 1; i < argc; i++)
		if (load_config(argv[i]))
			return fatal("cannot read the config file");
	if (cfg_site[strspn(cfg_site, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
				      "0123456789._-")] || strlen(cfg_site) > 64)
		return fatal("bad site name");
	if (cfg_local[strspn(cfg_local, "0123456789abcdefABCDEF.:/,")])
		return fatal("bad local networks");

	curl_global_init(CURL_GLOBAL_DEFAULT);
	multi = curl_multi_init();
	if (!multi)
		return fatal("out of memory");
	if (*cfg_url && (err = setup_curl()))
		return fatal(err);

	local_only = !*cfg_ports && *cfg_local && *cfg_url;
	open_ports();
	if (!n_listeners && !local_only)
		return fatal("no port could be opened");

	sigemptyset(&sigs);
	sigaddset(&sigs, SIGTERM);
	sigaddset(&sigs, SIGINT);
	sigprocmask(SIG_BLOCK, &sigs, NULL);
	fds[n_listeners].fd = signalfd(-1, &sigs, SFD_CLOEXEC | SFD_NONBLOCK);
	fds[n_listeners].events = CURL_WAIT_POLLIN;
	if (fds[n_listeners].fd < 0)
		return fatal("signalfd failed");

	event("\"start\",\"site\":\"%s\",\"listeners\":%d,\"report\":%s",
	      cfg_site, n_listeners, *cfg_url ? "true" : "false");
	if (*cfg_local && *cfg_url)
		next_local = now_ms();
	run();
	event("\"stop\",\"unreported\":%d", q_len);
	return 0;
}
