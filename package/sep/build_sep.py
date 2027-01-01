# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build helper for MinimalAppleSEP (software SEP companion for MinimalAppleACM).

Modeled on package/acm/build_acm.py and UniXNU-uke's legacy-display builder
(minus the uke SM7675 QTEE/RPMB bridge: sheng uses the
platform-identity/software-ephemeral backend). Caller supplies
compile_c/compile_cpp (src, dst, extra) and make_late(objcopy, src, late, name).
"""
from pathlib import Path


def build_sep_objects(*, pkg: Path, out: Path, objcopy: str,
                      compile_c, compile_cpp, make_late):
    sep_dir = pkg / 'sep'
    sep_out = out / 'sep'
    sep_out.mkdir(parents=True, exist_ok=True)
    inc_flags = ('-I', str(sep_dir))

    reg_o = sep_out / 'MinimalAppleSEPRegistry.o'
    probe_o = sep_out / 'MinimalAppleSEPProbe.o'
    drv_o = sep_out / 'MinimalAppleSEP.o'
    drv_late = sep_out / 'MinimalAppleSEP.late.o'

    compile_c(sep_dir / 'MinimalAppleSEPRegistry.c', reg_o, inc_flags)
    compile_cpp(sep_dir / 'MinimalAppleSEPProbe.cpp', probe_o, inc_flags)
    compile_cpp(sep_dir / 'MinimalAppleSEP.cpp', drv_o, inc_flags)
    make_late(objcopy, drv_o, drv_late, 'MinimalAppleSEP.cpp')

    objs = [reg_o, probe_o, drv_late]
    print(f'SUCCESS MinimalAppleSEP: {len(objs)} objects (software-ephemeral)')
    return objs
