/*
 * Smoke test for the static library: links libnecrofs_ffi.a with the system C compiler and
 * exercises every exported function through necrofs.h.
 *
 * usage: smoke <gpt-fat32-disk-image> <empty-output-folder>
 * Prints one "ok <step>" line per step and exits 0 when every step passed.
 */
#include "necrofs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void check(int condition, const char *step, const char *detail) {
    if (condition) {
        printf("ok %s\n", step);
    } else {
        const char *err = necrofs_last_error();
        printf("FAIL %s: %s (last error: %s)\n", step, detail ? detail : "", err ? err : "none");
        failures++;
    }
}

/* Check that a JSON result contains a substring, then free it. */
static void expect(char *json, const char *needle, const char *step) {
    check(json != NULL && strstr(json, needle) != NULL, step, json);
    necrofs_string_free(json);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <gpt-fat32-disk-image> <output-folder>\n", argv[0]);
        return 2;
    }
    const char *image = argv[1];
    char options[4096];

    check(necrofs_abi_version() == NECROFS_ABI_VERSION, "abi_version", NULL);
    const char *version = necrofs_version();
    check(version != NULL && strlen(version) > 0, "version", version);

    expect(necrofs_probe(image), "\"table\":\"gpt\"", "probe");
    expect(necrofs_scan(image, "{\"partition\":1}"), "secret", "scan_full");
    expect(necrofs_scan(image, "{\"partition\":1,\"only\":[\"report.pdf\"]}"), "report.pdf",
           "scan_only");
    expect(necrofs_scan(image, "{\"partition\":1,\"filters\":[\"kind:deleted\"]}"),
           "\"deleted\":true", "scan_filter");
    expect(necrofs_check(image, NULL), "\"ok\":true", "check");

    snprintf(options, sizeof options,
             "{\"partition\":1,\"target\":\"%s\",\"only\":[\"report.pdf\"],\"verify\":true}",
             argv[2]);
    expect(necrofs_extract(image, options), "\"verify_failures\":0", "extract");

    unsigned char log_page[512];
    memset(log_page, 0, sizeof log_page);
    log_page[0] = 0x04;
    log_page[1] = 315 & 0xff;
    log_page[2] = 315 >> 8;
    expect(necrofs_smart_decode(log_page, sizeof log_page, "nvme"), "\"status\"", "smart_decode");

    expect(necrofs_hash_file(image), "\"sha256\"", "hash_file");

    /* Error path: NULL result, a JSON error, and no crash. */
    char *bad = necrofs_scan(image, "{\"unknown_option\":true}");
    const char *err = necrofs_last_error();
    check(bad == NULL && err != NULL && strstr(err, "\"code\":\"USAGE\"") != NULL, "error_path",
          err);
    necrofs_string_free(bad); /* NULL is ignored */
    check(necrofs_probe(NULL) == NULL, "null_argument", NULL);

    /* Success clears the last error. */
    char *ok = necrofs_hash_file(image);
    check(ok != NULL && necrofs_last_error() == NULL, "error_cleared", NULL);
    necrofs_string_free(ok);

    if (failures) {
        printf("%d step(s) failed\n", failures);
        return 1;
    }
    printf("all steps passed\n");
    return 0;
}
