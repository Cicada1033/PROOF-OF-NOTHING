/*
 * PROOF-OF-NOTHING Native Unix (Linux / macOS) Desktop & CLI Launcher
 * Architect: iO33 | BTC: 1AK9GWDLoddK9gv89o8YVjz4mLrgFjVyZC
 *
 * Performs automatic dynamic port discovery and conflict avoidance across both
 * IPv4 (127.0.0.1) and IPv6 (::1) loopback interfaces, then launches the local
 * HTTP/GUI runner and optionally opens the native desktop browser window.
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t g_child_pid = -1;

static void forward_signal(int sig) {
  if (g_child_pid > 0) {
    kill((pid_t)g_child_pid, sig);
  }
}

static int probe_ipv4_loopback(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 0;
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int ok = (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
  close(fd);
  return ok;
}

static int probe_ipv6_loopback(int port) {
  int fd = socket(AF_INET6, SOCK_STREAM, 0);
  if (fd < 0) {
    /* If IPv6 is disabled on the kernel, do not block IPv4 binding */
    return (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT) ? 1 : 0;
  }
  int v6only = 1;
  setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
  struct sockaddr_in6 addr6;
  memset(&addr6, 0, sizeof(addr6));
  addr6.sin6_family = AF_INET6;
  addr6.sin6_port = htons((uint16_t)port);
  addr6.sin6_addr = in6addr_loopback;
  int rc = bind(fd, (struct sockaddr *)&addr6, sizeof(addr6));
  int saved = errno;
  close(fd);
  if (rc == 0) return 1;
  if (saved == EADDRNOTAVAIL || saved == EAFNOSUPPORT) return 1;
  return 0;
}

static int discover_free_loopback_port(int preferred_port) {
  int start = (preferred_port >= 1024 && preferred_port <= 65000) ? preferred_port : 8080;
  for (int offset = 0; offset < 64; offset++) {
    int candidate = start + offset;
    if (probe_ipv4_loopback(candidate) && probe_ipv6_loopback(candidate)) {
      return candidate;
    }
  }
  return 0;
}

int main(int argc, char **argv) {
  int preferred_port = 8080;
  int open_gui = 0;
  int verify_only = 0;
  int print_port_only = 0;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
      preferred_port = atoi(argv[++i]);
    } else if (strcmp(argv[i], "--open") == 0) {
      open_gui = 1;
    } else if (strcmp(argv[i], "--verify") == 0) {
      verify_only = 1;
    } else if (strcmp(argv[i], "--probe-port") == 0) {
      print_port_only = 1;
    } else if (strcmp(argv[i], "--version") == 0) {
      printf("proof-of-nothing-native 1.0.0 (Architect: iO33)\n");
      return 0;
    }
  }

  int chosen_port = discover_free_loopback_port(preferred_port);
  if (print_port_only) {
    printf("%d\n", chosen_port);
    return chosen_port > 0 ? 0 : 1;
  }

  if (verify_only) {
    char *vargs[] = {"node", "scripts/verify.mjs", NULL};
    execvp("node", vargs);
    perror("execvp(node scripts/verify.mjs)");
    return 1;
  }

  char port_buf[16];
  snprintf(port_buf, sizeof(port_buf), "%d", chosen_port > 0 ? chosen_port : 8080);

  signal(SIGINT, forward_signal);
  signal(SIGTERM, forward_signal);

  pid_t pid = fork();
  if (pid < 0) {
    perror("fork");
    return 1;
  }
  if (pid == 0) {
    char *node_args[8];
    int idx = 0;
    node_args[idx++] = "node";
    node_args[idx++] = "runner/local-server.mjs";
    node_args[idx++] = "--port";
    node_args[idx++] = port_buf;
    if (open_gui) {
      node_args[idx++] = "--open";
    }
    node_args[idx] = NULL;
    execvp("node", node_args);
    perror("execvp(node runner/local-server.mjs)");
    _exit(127);
  }

  g_child_pid = pid;
  int status = 0;
  waitpid(pid, &status, 0);
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  return 0;
}
