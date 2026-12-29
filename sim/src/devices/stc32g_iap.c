/* stc32g_iap.c — STC32G IAP/EEPROM 设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_iap.h"
#include "stc32g_regs.h"
#include <string.h>

void sim_stc32g_iap_reset(SimStc32gIap *i)
{
    /* 原 soc.c 的 iap_seq 是函数内 static, CPU/外设 reset 不清零; 保持
     * 行为一致 (init 时 memset 已保证冷启动 seq=0)。 */
    (void)i;
}

void sim_stc32g_iap_trigger(SimStc32gIap *i)
{
    if (!i || !i->sfr || !i->eeprom || !i->eeprom_size) return;
    uint8_t trig = i->sfr[0xC6 - 0x80];
    if (trig == 0x5A) { i->seq = 1; return; }
    if (trig == 0xA5 && i->seq == 1) {
        i->seq = 0;
        if (!(i->sfr[0xC7 - 0x80] & 0x80))  /* IAPEN */
            return;
        uint8_t cmd  = i->sfr[0xC5 - 0x80];
        uint32_t addr = ((uint32_t)(i->sfr[0xF6 - 0x80] & 0x03) << 16)
                      | ((uint32_t)i->sfr[0xC3 - 0x80] << 8)
                      | i->sfr[0xC4 - 0x80];
        addr &= i->eeprom_size - 1;
        switch (cmd) {
        case IAP_CMD_READ:
            i->sfr[0xC2 - 0x80] = i->eeprom[addr];
            break;
        case IAP_CMD_PROG:
            i->eeprom[addr] = i->sfr[0xC2 - 0x80];
            break;
        case IAP_CMD_ERASE:
            memset(&i->eeprom[addr & ~0x1FFu], 0xFF, 512);
            break;
        }
        i->sfr[0xC6 - 0x80] = 0x00;
    } else {
        i->seq = 0;
    }
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_iap_reset((SimStc32gIap *)dev->state);
    return 0;
}

void sim_stc32g_iap_init(SimStc32gIap *i)
{
    memset(i, 0, sizeof(*i));
    i->dev.name = "stc32g_iap";
    i->dev.state = i;
    i->dev.reset = dev_reset;
}
