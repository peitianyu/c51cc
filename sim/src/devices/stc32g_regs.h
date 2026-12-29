/* stc32g_regs.h — STC32G SFR/XFR 地址与位定义 (设备共用, 无行为)
 *
 * 仅放常量, 避免各设备文件重复定义导致漂移；语义仍由各设备实现。
 */
#ifndef SIM_DEVICE_STC32G_REGS_H
#define SIM_DEVICE_STC32G_REGS_H

/* XFR 窗口基址 (0xFA00-0xFFFF -> xfr[0..0x5FF]) */
#define STC32G_XFR_LO   0xFA00u

/* TCON 0x88 */
#define TCON_IE0  0x01
#define TCON_IT1  0x02
#define TCON_IE1  0x04
#define TCON_TR0  0x10
#define TCON_TF0  0x20
#define TCON_TR1  0x40
#define TCON_TF1  0x80

/* IE 0xA8 */
#define IE_EA     0x80
#define IE_ELVD   0x40
#define IE_EADC   0x20
#define IE_ES     0x10
#define IE_ET1    0x08
#define IE_EX1    0x04
#define IE_ET0    0x02
#define IE_EX0    0x01

/* IE2 0xAF */
#define IE2_ES2   0x01
#define IE2_ESPI  0x02
#define IE2_ET2   0x04
#define IE2_ES3   0x08
#define IE2_ES4   0x10
#define IE2_ET3   0x20
#define IE2_ET4   0x40
#define IE2_EUSB  0x80

/* INTCLKO 0x8F */
#define INTCLKO_EX2  0x10
#define INTCLKO_EX3  0x20
#define INTCLKO_EX4  0x40

/* AUXINTIF 0xEF */
#define AUXINTIF_LVDIF  0x01
#define AUXINTIF_INT2IF 0x10
#define AUXINTIF_INT3IF 0x20
#define AUXINTIF_INT4IF 0x40

/* AUXR 0x8E */
#define AUXR_T0x12  0x80
#define AUXR_T1x12  0x40
#define AUXR_T2R    0x10
#define AUXR_T2x12  0x04

/* T4T3M 0xDD */
#define T4T3M_T4R   0x80
#define T4T3M_T4x12 0x20
#define T4T3M_T3R   0x08
#define T4T3M_T3x12 0x02

/* WDT_CONTR 0xC1 */
#define WDT_EN_WDT    0x20
#define WDT_CLR_WDT   0x10
#define WDT_IDL_WDT   0x08
#define WDT_PS_MASK   0x07

/* ADC_CONTR 0xBC */
#define ADC_POWER  0x80
#define ADC_START  0x40
#define ADC_FLAG   0x20
#define ADC_CHS    0x0F

/* SPSTAT 0xCD / SPCTL 0xCE */
#define SPIF  0x80
#define WCOL  0x40
#define SPEN  0x40

/* CMPCR1 0xE6 */
#define CMP_CMPEN  0x80
#define CMP_CMPIF  0x40
#define CMP_PIE    0x20
#define CMP_NIE    0x10
#define CMP_CMPRES 0x08

/* IAP 命令 */
#define IAP_CMD_READ  1
#define IAP_CMD_PROG  2
#define IAP_CMD_ERASE 3

/* XFR 偏移 (0xFA00 基) */
#define XFR_TM0PS   0xFEA0
#define XFR_TM1PS   0xFEA1
#define XFR_TM2PS   0xFEA2
#define XFR_TM3PS   0xFEA3
#define XFR_TM4PS   0xFEA4
#define XFR_T3T4PS  0xFEAC
#define XFR_ADCTIM  0xFEA8
#define XFR_RTCCR   0xFE60
#define XFR_RTCCFG  0xFE61
#define XFR_RTCIEN  0xFE62
#define XFR_RTCIF   0xFE63
#define XFR_SSEC    0xFE76
#define XFR_SEC     0xFE75
#define XFR_I2CCFG  0xFE80
#define XFR_I2CMSCR 0xFE81
#define XFR_I2CMSST 0xFE82
#define XFR_I2CSLST 0xFE84
#define XFR_I2CTXD  0xFE86
#define XFR_I2CRXD  0xFE87
#define XFR_PWMA_CR1   0xFEC0
#define XFR_PWMA_CNTRH 0xFECE
#define XFR_PWMA_CNTRL 0xFECF
#define XFR_PWMA_ARRH  0xFED2
#define XFR_PWMA_ARRL  0xFED3
#define XFR_PWMA_IER   0xFEC4
#define XFR_PWMA_SR1   0xFEC5
#define XFR_PWMA_SR2   0xFEC6
#define XFR_PWMB_CR1   0xFEE0
#define XFR_PWMB_CNTRH 0xFEEE
#define XFR_PWMB_CNTRL 0xFEEF
#define XFR_PWMB_ARRH  0xFEF2
#define XFR_PWMB_ARRL  0xFEF3
#define XFR_PWMB_IER   0xFEE4
#define XFR_PWMB_SR1   0xFEE5
#define XFR_PWMB_SR2   0xFEE6
/* DMA M2M */
#define XFR_DMA_M2M_CFG   0xFA00
#define XFR_DMA_M2M_CR    0xFA01
#define XFR_DMA_M2M_STA   0xFA02
#define XFR_DMA_M2M_AMT   0xFA03
#define XFR_DMA_M2M_DONE  0xFA04
#define XFR_DMA_M2M_TXAH  0xFA05
#define XFR_DMA_M2M_TXAL  0xFA06
#define XFR_DMA_M2M_RXAH  0xFA07
#define XFR_DMA_M2M_RXAL  0xFA08
#define XFR_DMA_M2M_AMTH  0xFA80
#define XFR_DMA_M2M_DONEH 0xFA81

/* 行为参数 */
#define CMP_TOGGLE_PERIOD 1000   /* CMPEN 后每 1000 周期模拟输入翻转一次 */
#define I2C_TX_CYCLES     800    /* I2C 主模式发送完成周期 */

#endif /* SIM_DEVICE_STC32G_REGS_H */
