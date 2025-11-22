#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <tls.h>
#include <unistd.h>

#define NUM_CONNS 10
#define MAX_RESPS 10000

int inet_resolve(struct sockaddr_in *out, const char *hostname, const char *port);
int tls_connect_nonblock(struct tls *ctx, struct tls_config *config, struct sockaddr_in *addr, const char *servername);

enum state {
	STATE_CONNECT,
	STATE_HANDSHAKE,
	STATE_WRITE,
	STATE_CLOSE,
};

int main(int argc, char *argv[]) {
	int		   fds[NUM_CONNS]   = {};
	int		   off[NUM_CONNS]   = {};
	enum state	   sta[NUM_CONNS]   = {};
	struct tls	  *tls[NUM_CONNS]   = {};
	int		   match[NUM_CONNS] = {};
	char		   needle[]	    = "HTTP/1.1";
	char		   needle_len	    = strlen(needle);
	struct sockaddr_in addr		    = {};
	struct tls_config *config	    = NULL;
	char		   req[1024]	    = {};
	int		   req_len	    = 0;
	char		   discard[32768]   = {};
	char		  *hostname;
	char		  *port;
	int		   stat_connects   = 0;
	int		   stat_handshakes = 0;
	int		   stat_requests   = 0;
	int		   stat_responses  = 0;
	int		   stat_closes	   = 0;
	unsigned long	   time_start	   = 0;

	if (argc != 3) {
		printf("usage: wimp <hostname> <port>\n");
		return 0;
	}

	hostname = argv[1];
	port	 = argv[2];
	req_len	 = snprintf(req, sizeof(req), "GET / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", hostname);

	if (req_len >= sizeof(req)) {
		fprintf(stderr, "hostname too long\n");
		return -1;
	}

	if (inet_resolve(&addr, hostname, port) != 0) {
		perror("resolve hostname");
		return -1;
	}

	if ((config = tls_config_new()) == NULL) {
		fprintf(stderr, "tls_config_new\n");
		return -1;
	}

	for (int i = 0; i < NUM_CONNS; i++) {
		tls[i] = tls_client();
	}

	printf("connects:   %d\n", stat_connects);
	printf("handshakes: %d\n", stat_handshakes);
	printf("requests:   %d\n", stat_requests);
	printf("responses:  %d\n", stat_responses);
	printf("closes:     %d\n", stat_closes);

	time_start = time(NULL);

	for (;;) {
		for (int i = 0; i < NUM_CONNS; i++) {
			switch (sta[i]) {
			case STATE_CONNECT: {
				fds[i] = tls_connect_nonblock(tls[i], config, &addr, hostname);
				if (fds[i] == -1) {
					continue;
				}
				sta[i] = STATE_HANDSHAKE;
				stat_connects++;
			} break;
			case STATE_HANDSHAKE: {
				int ret = tls_handshake(tls[i]);
				if (ret == -1) {
					sta[i] = STATE_CLOSE;
					continue;
				} else if (ret == TLS_WANT_POLLIN || ret == TLS_WANT_POLLOUT) {
					continue;
				}
				sta[i] = STATE_WRITE;
				off[i] = 0;
				stat_handshakes++;
			} break;
			case STATE_WRITE: {
				int r = tls_read(tls[i], discard, sizeof(discard));
				if (r == -1) {
					sta[i] = STATE_CLOSE;
					continue;
				} else if (r != TLS_WANT_POLLIN && r != TLS_WANT_POLLOUT) {
					// count responses
					for (int j = 0; j < r; j++) {
						if (discard[j] == needle[match[i]]) {
							match[i]++;
							if (match[i] == needle_len) {
								stat_responses++;
								match[i] = 0;

#ifdef MAX_RESPS
								if (stat_responses == MAX_RESPS) {
									return 0;
								}
#endif
							}
						} else {
							match[i] = 0;
						}
					}
				}

				int w = tls_write(tls[i], req + off[i], req_len - off[i]);
				if (w == -1) {
					sta[i] = STATE_CLOSE;
					continue;
				} else if (w == TLS_WANT_POLLIN || w == TLS_WANT_POLLOUT) {
					continue;
				}

				off[i] += w;
				if (off[i] >= req_len) {
					off[i] = 0;
					stat_requests++;
				}

			} break;
			case STATE_CLOSE: {
				tls_close(tls[i]);
				tls_reset(tls[i]);
				close(fds[i]);
				sta[i] = STATE_CONNECT;
				off[i] = 0;
				fds[i] = 0;
				stat_closes++;
			} break;
			}

			int time_elapsed = time(NULL) - time_start;

			printf("\r");
			printf("\033[A");
			printf("\033[A");
			printf("\033[A");
			printf("\033[A");
			printf("\033[A");
			printf("connects:   %-7d\n", stat_connects);
			printf("handshakes: %-7d\n", stat_handshakes);
			printf("requests:   %-7d (%d/sec)             \n", stat_requests,
			       time_elapsed > 0 ? stat_requests / time_elapsed : 0);
			printf("responses:  %-7d (%d/sec)             \n", stat_responses,
			       time_elapsed > 0 ? stat_responses / time_elapsed : 0);
			printf("closes:     %-7d\n", stat_closes);
		}

		usleep(1000);
	}

	printf("bye!\n");
}

int inet_resolve(struct sockaddr_in *out, const char *hostname, const char *port) {
	struct addrinfo	 hints = {};
	struct addrinfo *res   = NULL;

	hints.ai_family	  = AF_INET;
	hints.ai_socktype = SOCK_STREAM;

	int status = getaddrinfo(hostname, port, &hints, &res);
	if (status != 0)
		return -1;

	memcpy(out, res->ai_addr, sizeof(struct sockaddr_in));

	freeaddrinfo(res);
	return 0;
}

int tls_connect_nonblock(struct tls *ctx, struct tls_config *config, struct sockaddr_in *addr, const char *servername) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		return -1;
	}

	int set = 1;
	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &set, sizeof(set));

	int flags = fcntl(fd, F_GETFL, 0);
	if (flags == -1) {
		close(fd);
		return -1;
	}

	if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
		close(fd);
		return -1;
	}

	int ret = connect(fd, (struct sockaddr *)addr, sizeof(struct sockaddr_in));
	if (ret < 0 && errno != EINPROGRESS) {
		close(fd);
		return -1;
	}

	tls_reset(ctx);

	if (tls_configure(ctx, config) == -1) {
		close(fd);
		return -1;
	}

	if (tls_connect_socket(ctx, fd, servername) == -1) {
		close(fd);
		return -1;
	}

	return fd;
}
