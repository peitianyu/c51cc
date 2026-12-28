#ifndef C251_ENCODE_H
#define C251_ENCODE_H

#include "c251_gen.h"

void c251_encode(C251GenContext* ctx, ObjFile* obj);

/* 局部编码模式 (c251_gen 生成阶段调用): 允许未解析的外部符号 (链接/输出阶段
 * 重新 encode 时再严格检查) — 多文件编译/库函数 (strlen 等) 需要。 */
void c251_encode_set_partial(int on);

#endif
