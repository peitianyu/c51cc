/* stc32g_adc.c — STC32G ADC 设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_adc.h"
#include "stc32g_regs.h"
#include <string.h>

void sim_stc32g_adc_start(SimStc32gAdc *a)
{
    if (!a || !a->sfr) return;
    if (!(a->sfr[0xBC - 0x80] & ADC_POWER))
        return;
    /* 转换时间由 ADCCFG.SPEED 决定: 约 2^(9-SPEED) 周期。 */
    uint8_t speed = (a->sfr[0xDE - 0x80] >> 5) & 0x07;
    uint32_t t = 16u << (speed > 4 ? 4 : speed);
    if (t > 4096) t = 4096;
    a->conv_cy = (int)t;
}

static void adc_finish(SimStc32gAdc *a)
{
    /* 可编程结果: 通道低 3 位 → 12 位结果 = 0x0300 + ch*0x40 (模拟
       固定电压); 高位 ADC_RES=结果>>4? 按 RESFMT: 0=10bit, 1=12bit。
       默认 RESFMT=0: ADC_RES=高 8 位, ADC_RESL=低 2 位在高 2 bit。 */
    uint8_t ch = a->sfr[0xBC - 0x80] & ADC_CHS;
    uint16_t v = (uint16_t)(0x300u + ((uint16_t)ch << 6)) & 0x3FF;
    if (a->sfr[0xDE - 0x80] & 0x20) {   /* RESFMT=1: 12 位 */
        a->sfr[0xBD - 0x80] = (uint8_t)(v >> 4);
        a->sfr[0xBE - 0x80] = (uint8_t)((v & 0x0F) << 4);
    } else {                            /* RESFMT=0: 10 位 */
        a->sfr[0xBD - 0x80] = (uint8_t)(v >> 2);
        a->sfr[0xBE - 0x80] = (uint8_t)((v & 0x03) << 6);
    }
    a->sfr[0xBC - 0x80] |= ADC_FLAG;    /* 置完成标志 */
    a->sfr[0xBC - 0x80] &= ~ADC_START;
    if ((a->sfr[0xA8 - 0x80] & IE_EADC) && a->irq_requested)
        *a->irq_requested = 1;
}

void sim_stc32g_adc_reset(SimStc32gAdc *a)
{
    if (a) a->conv_cy = -1;
}

void sim_stc32g_adc_tick(SimStc32gAdc *a)
{
    if (!a || !a->sfr) return;
    if (a->conv_cy >= 0) {
        if (--a->conv_cy == 0)
            adc_finish(a);
    }
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_adc_reset((SimStc32gAdc *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_adc_tick((SimStc32gAdc *)dev->state);
}

void sim_stc32g_adc_init(SimStc32gAdc *a)
{
    memset(a, 0, sizeof(*a));
    a->conv_cy = -1;
    a->dev.name = "stc32g_adc";
    a->dev.state = a;
    a->dev.reset = dev_reset;
    a->dev.tick = dev_tick;
}
