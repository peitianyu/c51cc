/* stc32g_pwm.h — STC32G PWMA/PWMB 设备 (计数 + 更新事件中断)
 *
 * 状态 (pwm_pend/pwm_cnt/pwm_pre) 从 MCS251 移入；寄存器在 XFR 窗口。
 */
#ifndef SIM_DEVICE_STC32G_PWM_H
#define SIM_DEVICE_STC32G_PWM_H

#include "sim.h"
#include <stdint.h>

typedef struct SimStc32gPwm {
    SimDevice dev;
    uint8_t *xfr;
    int *irq_requested;
    uint8_t pend;           /* bit0=PWMA bit1=PWMB 更新中断挂起 */
    uint16_t cnt[2];        /* PWMA/PWMB 计数器 (CNTR) */
    uint16_t pre[2];        /* PWMA/PWMB 预分频子计数 */
} SimStc32gPwm;

void sim_stc32g_pwm_init(SimStc32gPwm *p);
void sim_stc32g_pwm_reset(SimStc32gPwm *p);
void sim_stc32g_pwm_tick(SimStc32gPwm *p);
void sim_stc32g_pwm_tick_ch(SimStc32gPwm *p, int which);
void sim_stc32g_pwm_write_cntr(SimStc32gPwm *p, int which, uint16_t v);
void sim_stc32g_pwm_clear_pend(SimStc32gPwm *p, int which);

#endif /* SIM_DEVICE_STC32G_PWM_H */
