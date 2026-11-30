#include <csignal>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc > 2 && std::strcmp(argv[1], "check-group") == 0) {
        return getpgrp() == std::strtol(argv[2], nullptr, 10) ? 0 : 1;
    }
    if (argc > 1 && std::strcmp(argv[1], "hang") == 0) {
        signal(SIGTERM, SIG_IGN);
        while (true) {
            pause();
        }
    }
    sigset_t current_mask;
    if (pthread_sigmask(SIG_BLOCK, nullptr, &current_mask) != 0) {
        return 2;
    }

    return sigismember(&current_mask, SIGINT) == 1 || sigismember(&current_mask, SIGTERM) == 1 ? 1 : 0;
}
