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
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz <= 0) { fclose(f); return -1; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); return -1; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (n == 0) { free(buf); return -1; }
    int rc = ops->write_mem(s->cpu, SIM_SPACE_CODE, addr, buf, n);
    free(buf);
    if (rc != 0) return -1;
    if (addr == 0 && ops->set_code_range)
        ops->set_code_range(s->cpu, 0, (uint32_t)(n - 1));
    return 0;
}

static uint16_t rd16le(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64le(const uint8_t *p)
{
    return (uint64_t)rd32le(p) | ((uint64_t)rd32le(p + 4) << 32);
}

/* ELF32/ELF64 (little-endian) 加载：仅处理 PT_LOAD 段，经架构 map_load_addr
 * 写入各段并设置 PC=e_entry。 */
int sim_load_elf(Sim *s, const char *path)
{
    if (!s || !path) return -1;
    const SimArchOps *ops = sim_ops(s);
    if (!ops || !ops->write_mem || !ops->map_load_addr) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz < 52) { fclose(f); return -1; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); return -1; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return -1; }
    fclose(f);

    if (buf[0] != 0x7F || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') {
        free(buf);
        return -1;
    }
    int cls = buf[4];       /* 1=ELF32, 2=ELF64 */
    int data = buf[5];      /* 1=LE */
    if (data != 1 || (cls != 1 && cls != 2)) { free(buf); return -1; }

    uint64_t entry, phoff;
    uint16_t phentsize, phnum;
    if (cls == 1) {
        entry = rd32le(buf + 24);
        phoff = rd32le(buf + 28);
        phentsize = rd16le(buf + 42);
        phnum = rd16le(buf + 44);
    } else {
        entry = rd64le(buf + 24);
        phoff = rd64le(buf + 32);
        phentsize = rd16le(buf + 54);
        phnum = rd16le(buf + 56);
    }
    if (phentsize == 0) { free(buf); return -1; }

    int loaded = 0;
    for (uint16_t i = 0; i < phnum; i++) {
        uint64_t off = phoff + (uint64_t)i * phentsize;
        if (off + phentsize > (uint64_t)sz) break;
        const uint8_t *ph = buf + off;
        uint32_t p_type = rd32le(ph);
        if (p_type != 1) continue;   /* PT_LOAD */
        uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz;
        if (cls == 1) {
            p_offset = rd32le(ph + 4);
            p_vaddr = rd32le(ph + 8);
            p_paddr = rd32le(ph + 12);
            p_filesz = rd32le(ph + 16);
            p_memsz = rd32le(ph + 20);
        } else {
            p_offset = rd64le(ph + 8);
            p_vaddr = rd64le(ph + 16);
            p_paddr = rd64le(ph + 24);
            p_filesz = rd64le(ph + 32);
            p_memsz = rd64le(ph + 40);
        }
        if (p_offset + p_filesz > (uint64_t)sz) continue;
        uint64_t base = p_paddr ? p_paddr : p_vaddr;
        for (uint64_t k = 0; k < p_memsz; k++) {
            uint8_t v = (k < p_filesz) ? buf[p_offset + k] : 0;
            SimSpace sp = SIM_SPACE_CODE;
            uint32_t dst = 0;
            if (ops->map_load_addr(s->cpu, (uint32_t)(base + k), 1, &sp, &dst))
                ops->write_mem(s->cpu, sp, dst, &v, 1);
        }
        loaded++;
    }
    free(buf);
    if (!loaded) return -1;
    if (entry != 0) sim_set_pc(s, entry);
    return 0;
}

int sim_load_firmware(Sim *s, const char *path)
{
    if (!s || !path) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t magic[4] = {0};
    size_t n = fread(magic, 1, sizeof magic, f);
    fclose(f);
    if (n >= 4 && magic[0] == 0x7F && magic[1] == 'E'
        && magic[2] == 'L' && magic[3] == 'F')
        return sim_load_elf(s, path);
    if (n >= 1 && magic[0] == ':')
        return sim_load_hex(s, path);
    return sim_load_bin(s, path, 0);
}
