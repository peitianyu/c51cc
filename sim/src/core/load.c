/* load.c — 通用固件加载器：Intel HEX (00/01/02/04 + 校验和) 与裸 bin
 *
 * 地址路由由架构后端 map_load_addr() 决定（8051/251 的 CODE/EDATA/XRAM 映射），
 * 字节写入经 ops->write_mem()，与架构内存模型解耦。
 */
#include "sim_internal.h"
#include <stdlib.h>
#include <string.h>

static int hexval(int ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

static int load_hex_stream(Sim *s, FILE *f)
{
    const SimArchOps *ops = sim_ops(s);
    if (!ops || !ops->write_mem || !ops->map_load_addr) return -1;

    char line[1024];
    unsigned long base = 0;
    int base_seen = 0;
    int nrec = 0;

    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p != ':') continue;
        p++;

        unsigned cnt = 0, addr = 0, type = 0, sum = 0, cksum = 0;
        int h;
        h = hexval((unsigned char)p[0]); if (h < 0) return -1; cnt = (unsigned)h; p++;
        h = hexval((unsigned char)p[0]); if (h < 0) return -1; cnt = (cnt << 4) | (unsigned)h; p++;
        sum += cnt;
        for (int i = 0; i < 4; i++) {
            h = hexval((unsigned char)*p++); if (h < 0) return -1;
            addr = (addr << 4) | (unsigned)h;
        }
        sum += (addr >> 8) & 0xFF;
        sum += addr & 0xFF;
        h = hexval((unsigned char)p[0]); if (h < 0) return -1; type = (unsigned)h; p++;
        h = hexval((unsigned char)p[0]); if (h < 0) return -1; type = (type << 4) | (unsigned)h; p++;
        sum += type;

        unsigned char data[256];
        for (unsigned i = 0; i < cnt; i++) {
            int h0 = hexval((unsigned char)p[0]);
            int h1 = hexval((unsigned char)p[1]);
            if (h0 < 0 || h1 < 0) return -1;
            data[i] = (unsigned char)((h0 << 4) | h1);
            p += 2;
            sum += data[i];
        }
        h = hexval((unsigned char)p[0]); if (h < 0) return -1; cksum = (unsigned)h; p++;
        h = hexval((unsigned char)p[0]); if (h < 0) return -1; cksum = (cksum << 4) | (unsigned)h; p++;
        if (((sum + cksum) & 0xFF) != 0) return -1;

        switch (type) {
        case 0x00: {
            unsigned long a = base + addr;
            SimSpace sp = SIM_SPACE_CODE;
            uint32_t dst = 0;
            if (ops->map_load_addr(s->cpu, (uint32_t)a, base_seen, &sp, &dst))
                ops->write_mem(s->cpu, sp, dst, data, cnt);
            nrec++;
            break;
        }
        case 0x01:
            return nrec > 0 ? 0 : -1;
        case 0x02:
            base = (unsigned long)((data[0] << 8) | data[1]) << 4;
            base_seen = 1;
            break;
        case 0x04:
            base = (unsigned long)((data[0] << 8) | data[1]) << 16;
            base_seen = 1;
            break;
        default:
            break;
        }
    }
    return nrec > 0 ? 0 : -1;
}

int sim_load_hex(Sim *s, const char *path)
{
    if (!s || !path) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    int rc = load_hex_stream(s, f);
    fclose(f);
    return rc;
}

int sim_load_bin(Sim *s, const char *path, uint32_t addr)
{
    if (!s || !path) return -1;
    const SimArchOps *ops = sim_ops(s);
    if (!ops || !ops->write_mem) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t buf[0x10000];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n == 0) return -1;
    if (ops->write_mem(s->cpu, SIM_SPACE_CODE, addr, buf, n) != 0) return -1;
    if (addr == 0 && ops->set_code_range)
        ops->set_code_range(s->cpu, 0, (uint32_t)(n - 1));
    return 0;
}

int sim_load_firmware(Sim *s, const char *path)
{
    if (!s || !path) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    int first = fgetc(f);
    if (first == ':') {
        ungetc(first, f);
        int rc = load_hex_stream(s, f);
        fclose(f);
        return rc;
    }
    fclose(f);
    return sim_load_bin(s, path, 0);
}
