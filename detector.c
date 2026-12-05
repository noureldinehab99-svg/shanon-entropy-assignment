#define _GNU_SOURCE
#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_READ ((size_t)1 << 20)


static double entropy_from_counts(const uint64_t counts[256], uint64_t total)
{
    if (total == 0)
        return 0.0;
    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i]) {
            double p = (double)counts[i] / (double)total;
            h -= p * log2(p);
        }
    }
    if (h < 0.0) h = 0.0;
    return h;
}


static int read_entropy(const char *path, double *h, uint64_t *total_out)
{
    if (path == NULL)
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint64_t counts[256] = {0};
    uint64_t total = 0;
    uint8_t buf[4096];

    while (total < MAX_READ) {
        size_t want = sizeof buf;
        if (want > MAX_READ - total)
            want = MAX_READ - total;
        ssize_t n = read(fd, buf, want);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        for (ssize_t i = 0; i < n; i++)
            counts[buf[i]]++;
        total += (uint64_t)n;
    }
    close(fd);

    *h = entropy_from_counts(counts, total);
    *total_out = total;
    return 0;
}

static char *join_path(const char *dir, const char *name)
{
    size_t dl = strlen(dir);
    size_t nl = strlen(name);
    char *path = malloc(dl + 1 + nl + 1);
    if (path == NULL)
        return NULL;

    memcpy(path, dir, dl);
    size_t pos = dl;
    if (dl == 0 || dir[dl - 1] != '/')
        path[pos++] = '/';
    memcpy(path + pos, name, nl);
    path[pos + nl] = '\0';
    return path;
}


double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;
    uint64_t counts[256] = {0};
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;
    return entropy_from_counts(counts, (uint64_t)len);
}

int looks_encrypted(const char *path, double threshold)
{
    double h;
    uint64_t total;
    if (read_entropy(path, &h, &total) != 0)
        return -1;
    if (total == 0)
        return 0;
    return h >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold, char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    struct dirent *e;

    while (count < max && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;

        char *path = join_path(dir, e->d_name);
        if (path == NULL)
            break;

        struct stat st;
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
            looks_encrypted(path, threshold) == 1) {
            flagged[count++] = path;
        } else {
            free(path);
        }
    }

    closedir(d);
    return count;
}


typedef struct {
    char   name[256];
    double entropy;
} entropy_snap;

size_t snapshot_dir(const char *dir, entropy_snap *out, size_t max);
int detect_entropy_jump(const char *dir, const entropy_snap *before,
                        size_t nbefore, double low, double high,
                        long window_sec, size_t min_files);

size_t snapshot_dir(const char *dir, entropy_snap *out, size_t max)
{
    if (dir == NULL || out == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    struct dirent *e;

    while (count < max && (e = readdir(d)) != NULL) {
        size_t nl = strlen(e->d_name);
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0 ||
            nl >= sizeof out[0].name)
            continue;

        char *path = join_path(dir, e->d_name);
        if (path == NULL)
            break;

        struct stat st;
        double h;
        uint64_t total;
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
            read_entropy(path, &h, &total) == 0) {
            memcpy(out[count].name, e->d_name, nl + 1);  
            out[count].entropy = h;
            count++;
        }
        free(path);
    }

    closedir(d);
    return count;
}

static int cmp_time(const void *a, const void *b)
{
    time_t x = *(const time_t *)a, y = *(const time_t *)b;
    return (x > y) - (x < y);
}


int detect_entropy_jump(const char *dir, const entropy_snap *before,
                        size_t nbefore, double low, double high,
                        long window_sec, size_t min_files)
{
    if (dir == NULL || (before == NULL && nbefore > 0) || window_sec < 0)
        return -1;
    if (nbefore == 0 || min_files == 0)
        return 0;
    if (nbefore > SIZE_MAX / sizeof(time_t))
        return -1;

    DIR *d = opendir(dir);
    if (d == NULL)
        return -1;

    time_t *times = malloc(nbefore * sizeof *times);   
    if (times == NULL) {
        closedir(d);
        return -1;
    }

    size_t njump = 0;
    struct dirent *e;

    while (njump < nbefore && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;

        const entropy_snap *old = NULL;
        for (size_t i = 0; i < nbefore; i++) {
            if (strcmp(before[i].name, e->d_name) == 0) {
                old = &before[i];
                break;
            }
        }
        if (old == NULL || old->entropy >= low)
            continue;

        char *path = join_path(dir, e->d_name);
        if (path == NULL)
            continue;

        struct stat st;
        double h;
        uint64_t total;
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
            read_entropy(path, &h, &total) == 0 &&
            total > 0 && h >= high) {
            times[njump++] = st.st_mtime;
        }
        free(path);
    }
    closedir(d);

    int result = 0;
    if (njump >= min_files) {
        qsort(times, njump, sizeof *times, cmp_time);
        size_t lo = 0;
        for (size_t hi = 0; hi < njump; hi++) {
            while (difftime(times[hi], times[lo]) > (double)window_sec)
                lo++;
            if (hi - lo + 1 >= min_files) {
                result = 1;
                break;
            }
        }
    }

    free(times);
    return result;
}
