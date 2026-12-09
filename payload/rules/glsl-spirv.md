---
trigger: glob
globs: "**/*.glsl, **/*.vert, **/*.frag, **/*.comp, **/*.rgen, **/*.rmiss, **/*.rchit, **/*.rahit, **/*.rint, **/*.rcall"
description: "Инварианты GLSL 450 и SPIR-V (shaderc): layout std140/std430/scalar, descriptor set/binding, push constants и численная стабильность."
---

# Инварианты GLSL 450 / SPIR-V

- **Выравнивание памяти (CPU ↔ GPU)**: при любом изменении UBO/SSBO/push constants сверяй размеры и смещения полей на стороне хоста и шейдера (`std140`: `vec3` выровнен по 16 байт, элементы массивов кратны 16 байт; `std430`; `EXT_scalar_block_layout`). Помни про гарантированный минимум push constants Vulkan — 128 байт.
- **Интерфейс пайплайна**: проверяй точное соответствие `set`, `binding`, типа дескриптора, `stageFlags`, входов/выходов между стадиями и push constant ranges одновременно в коде хоста и во всех затронутых шейдерах.
- **Численная стабильность**: защищай деления, `normalize(0)`, `inversesqrt`, `pow(negative, ...)`, `acos/asin` за пределами `[-1, 1]` и санитизируй `NaN`/`Inf` перед записью в history/аккумуляционные буферы.
- **Компиляция**: после изменений GLSL проверяй компиляцию в SPIR-V (`shaderc`, `glslc`, `glslangValidator` или проектная задача сборки) и при наличии — `spirv-val`.
