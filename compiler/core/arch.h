#ifndef CC_ARCH_H
#define CC_ARCH_H

/* 后端架构选择 (compiler/ 为多后端共用的前端/SSA/目标文件模块)。
 *
 * 构建时定义其一:
 *   CC_ARCH_C51  — 8051 后端 (c51cc, 默认)
 *   CC_ARCH_C251 — MCS-251 后端 (c251cc; 兼容旧宏 C251CC_BUILD)
 * 后续新增后端 (arm / riscv 等) 在此登记, 公共模块只依赖 CC_ARCH_* 判断,
 * 不再出现 c51/c251 专属命名。
 */

#if defined(C251CC_BUILD) && !defined(CC_ARCH_C251)
#define CC_ARCH_C251 1
#endif

#if !defined(CC_ARCH_C51) && !defined(CC_ARCH_C251)
#define CC_ARCH_C51 1
#endif

#if (defined(CC_ARCH_C51) + defined(CC_ARCH_C251)) != 1
#error "select exactly one backend: CC_ARCH_C51 or CC_ARCH_C251"
#endif

/* 目标预定义宏 (预处理器 __C51__ / __C251__) */
#if defined(CC_ARCH_C251)
#define CC_TARGET_MACRO "__C251__"
#else
#define CC_TARGET_MACRO "__C51__"
#endif

#endif /* CC_ARCH_H */
