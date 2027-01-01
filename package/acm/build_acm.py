# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build helper for MinimalAppleACM (software AppleCredentialManager for UniXNU ARM64 without SEP).

Adapted from UniXNU-iceland package/acm/build_acm.py. The caller supplies
compile_c/compile_cpp with the (src, dst, extra) signature and a make_late
(objcopy, src_o, late_o, src_filename) helper; scripts/build-gop-legacy-display-27.py
wraps sheng's compile_c (which takes a recipe argument) accordingly.
"""
from pathlib import Path


def build_acm_objects(
    *,
    pkg: Path,
    out: Path,
    objcopy: str,
    compile_c,
    compile_cpp,
    make_late,
):
    acm_dir = pkg / 'acm'
    acm_out = out / 'acm'
    acm_out.mkdir(parents=True, exist_ok=True)
    inc_flags = ('-I', str(acm_dir))

    reg_o = acm_out / 'MinimalAppleACMRegistry.o'
    probe_o = acm_out / 'MinimalAppleACMProbe.o'
    hooks_o = acm_out / 'ShengAcmHooks.o'
    drv_o = acm_out / 'MinimalAppleACM.o'
    drv_late = acm_out / 'MinimalAppleACM.late.o'

    compile_c(acm_dir / 'MinimalAppleACMRegistry.c', reg_o, inc_flags)
    compile_cpp(acm_dir / 'MinimalAppleACMProbe.cpp', probe_o, inc_flags)
    compile_cpp(acm_dir / 'ShengAcmHooks.cpp', hooks_o, inc_flags)
    compile_cpp(acm_dir / 'MinimalAppleACM.cpp', drv_o, inc_flags)
    make_late(objcopy, drv_o, drv_late, 'MinimalAppleACM.cpp')

    objs = [reg_o, probe_o, hooks_o, drv_late]
    print(f'SUCCESS MinimalAppleACM: {len(objs)} objects (deferred AppleCredentialManager)')
    return objs
