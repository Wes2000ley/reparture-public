#define _GNU_SOURCE
#include <linux/reboot.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <unistd.h>

int main(void)
{
    char command_line[1024];
    FILE *file;

    if (mount("proc", "/proc", "proc", 0, NULL))
        perror("mount proc");

    file = fopen("/proc/cmdline", "r");
    if (file && fgets(command_line, sizeof(command_line), file)) {
        fclose(file);
        if (strstr(command_line, "repart.maintenance=")) {
            sleep(2);
            printf("REPART_TEST_CMDLINE=%s", command_line);
            puts("IPXE_HTTPS_RESCUE_BOOT_PASSED");
            fflush(stdout);
            sync();
            reboot(LINUX_REBOOT_CMD_POWER_OFF);
        }
        printf("REPART_TEST_CMDLINE=%s", command_line);
    }

    puts("IPXE_HTTPS_RESCUE_BOOT_FAILED");
    fflush(stdout);
    sync();
    for (;;)
        pause();
}
