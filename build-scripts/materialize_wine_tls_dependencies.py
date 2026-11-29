#!/usr/bin/env python3
"""Offline, reproducible materializer for the pinned Wine TLS closure.

This deliberately has no downloader: archives and detached signatures are inputs
and are treated as untrusted until their lock digests have been checked.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent))
from _harness import HarnessError, arm64_macho_slices, sha256_file  # noqa: E402
from macho_reproducibility import _ad_hoc_sign, _normalize_reproducible_uuid, _macho_uuid_layout, _format_uuid  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOCK = ROOT / "Config/arm64ec-fex/ProtonMacWineTLSDependencies.lock.json"
COMPONENTS = ("gmp", "libunistring", "libtasn1", "nettle", "libidn2", "gnutls")
ARTIFACTS = ("gmp", "gnutls", "hogweed", "idn2", "nettle", "tasn1", "unistring")
EVIDENCE = "WineTLSDependencyEvidence.json"
EMBEDDED_LOCK = DEFAULT_LOCK.name
WINE_RUNTIME_RELATIVE = Path("lib/wine/aarch64-unix")
WINE_PROVENANCE_RELATIVE = Path("share/protonmac/wine-tls-dependencies")
WINE_LICENSE_RELATIVE = Path("share/licenses/protonmac-wine-tls")
LIVE_ROOT = Path.home() / "Library/Application Support/ProtonMac/Runtimes"


def _child_environment(environment: dict[str, str]) -> dict[str, str]:
    """Preserve an explicit Xcode selection without extending the lock contract."""
    result = dict(environment)
    if (developer_dir := os.environ.get("DEVELOPER_DIR")) is not None:
        result["DEVELOPER_DIR"] = developer_dir
    # An explicit SDK selection passes through too: when a newer Command Line Tools SDK is installed beside the
    # locked Xcode one, the bare compiler picks the newer SDK, which the Xcode linker cannot read. The lock still
    # verifies the SDK version through xcrun.
    if (sdkroot := os.environ.get("SDKROOT")) is not None:
        result["SDKROOT"] = sdkroot
    return result


def _within(path: Path, parent: Path) -> bool:
    try: path.relative_to(parent)
    except ValueError: return False
    return True

def _canonical(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def _regular(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_file(): raise HarnessError(f"{label} must be a regular non-symlink file")
    resolved = path.resolve(strict=True)
    if resolved.stat().st_nlink != 1: raise HarnessError(f"{label} must not be hard-linked")
    return resolved

# macOS SDK this TLS closure is locked to; see the build-dependency
# materializer for the re-baseline procedure (--emit-lock, then strict re-run).
EXPECTED_SDK_VERSION = "26.5"
GMP_BUILD_TRIPLET = "--build=aarch64-apple-darwin"
# Set by --emit-lock: record observed artifact identities instead of asserting.
_RECORD_LOCK: bool = False
# destinationFilename -> observed identity, harvested during an --emit-lock run
# (_publish hands _rewrite a COPY of each artifact, so record out of band).
_RECORDED: dict[str, dict[str, Any]] = {}


def validate_lock(lock: dict[str, Any]) -> list[str]:
    identity={"schemaVersion":1,"kind":"protonmac-wine-tls-dependency-lock","stage":"build-input","deployable":False,"architecture":"arm64","minimumMacOS":"14.0","sdkVersion":EXPECTED_SDK_VERSION}
    errors=[]
    if not isinstance(lock,dict) or any(lock.get(k)!=v for k,v in identity.items()) or set(lock)!={*identity,"build","sources","artifacts"}: errors.append("top-level contract is invalid")
    build=lock.get("build",{})
    expected_build={"commonConfigureArguments","componentConfigureArguments","componentOrder","environment","independentBuildCount","linkerDebugMapNormalization","logicalInstallPrefix","publishedPrefixInstallNameStyle","publishedTextPathNormalization","runtimeInstallNameStyle","stagedLibtoolArchivePolicy","uuidNormalization"}
    if not isinstance(build,dict) or set(build)!=expected_build or build.get("componentOrder")!=list(COMPONENTS) or build.get("independentBuildCount")!=2 or build.get("linkerDebugMapNormalization")!="apple-ld-reproducible-physical-oso-prefix-v1" or build.get("logicalInstallPrefix")!="/protonmac/wine-tls" or build.get("publishedPrefixInstallNameStyle")!="@rpath" or build.get("publishedTextPathNormalization")!="replace-lexical-and-physical-build-root-v1" or build.get("runtimeInstallNameStyle")!="@loader_path" or build.get("stagedLibtoolArchivePolicy")!="remove-after-each-component" or build.get("uuidNormalization")!="sha256-zero-uuid-and-code-signature-v1": errors.append("build contract is invalid")
    if not isinstance(build.get("componentConfigureArguments"),dict) or set(build.get("componentConfigureArguments",{}))!=set(COMPONENTS) or not isinstance(build.get("environment"),dict): errors.append("component build contract is invalid")
    else:
        environment=build["environment"]
        # gmp's config.guess picks CPU-tuned assembly from the build machine (applem1 on an
        # M1, generic aarch64 on an M3); a fixed triplet makes the bytes host-independent.
        if build["componentConfigureArguments"].get("gmp")!=[GMP_BUILD_TRIPLET]: errors.append("gmp build triplet must be pinned")
        required_cflags=("-ffile-prefix-map=$BUILD_ROOT_PHYSICAL=/protonmac/wine-tls", "-ffile-prefix-map=$BUILD_ROOT=/protonmac/wine-tls")
        required_ldflags=("-Wl,-reproducible", "-Wl,-oso_prefix,$BUILD_ROOT_PHYSICAL")
        if environment.get("PKG_CONFIG_SYSROOT_DIR")!="$BUILD_DESTDIR" or not all(flag in environment.get("CFLAGS","") for flag in required_cflags) or not all(flag in environment.get("LDFLAGS","") for flag in required_ldflags): errors.append("physical staging environment contract is invalid")
    sources=lock.get("sources",{})
    required_source={"archiveFilename","licenses","sha256","signatureFilename","signatureSha256","signatureUrl","sourceDirectory","url","version"}
    if not isinstance(sources,dict) or set(sources)!=set(COMPONENTS): errors.append("sources must be exact")
    else:
        for name,s in sources.items():
            if not isinstance(s,dict) or set(s)!=required_source or not isinstance(s["licenses"],list) or not re.fullmatch(r"[0-9a-f]{64}",s["sha256"]) or not re.fullmatch(r"[0-9a-f]{64}",s["signatureSha256"]): errors.append(f"{name} source contract is invalid")
    artifacts=lock.get("artifacts",{})
    required_artifact={"dependencies","destinationFilename","installName","normalizedUUID","runtimeSha256","source","sourceFilename"}
    if not isinstance(artifacts,dict) or set(artifacts)!=set(ARTIFACTS): errors.append("artifacts must be exact")
    else:
        for name,a in artifacts.items():
            if not isinstance(a,dict) or set(a)!=required_artifact or a["source"] not in COMPONENTS or a["installName"]!="@loader_path/"+a["destinationFilename"] or a["dependencies"]!=sorted(a["dependencies"]) or not re.fullmatch(r"[0-9a-f]{64}",a["runtimeSha256"]): errors.append(f"{name} artifact contract is invalid")
    # This is intentionally an identity lock, not merely a schema.  Keep the
    # comparison here too, so callers of validate_lock cannot accept a quietly
    # substituted source URL, digest, artifact UUID, or linker closure.
    try:
        reviewed=json.loads(DEFAULT_LOCK.read_text())
        if _canonical(lock)!=_canonical(reviewed): errors.append("lock content differs from reviewed repository lock")
    except (OSError,json.JSONDecodeError):
        errors.append("reviewed repository lock is unreadable")
    return errors

def _load_lock(path: Path) -> dict[str, Any]:
    selected=_regular(path,"lock")
    if sha256_file(selected)!=sha256_file(_regular(DEFAULT_LOCK,"repository lock")): raise HarnessError("selected lock differs from repository lock")
    try: lock=json.loads(selected.read_text())
    except (OSError,json.JSONDecodeError) as exc: raise HarnessError(f"invalid lock: {exc}") from exc
    errors=validate_lock(lock)
    if errors: raise HarnessError("invalid lock: "+"; ".join(errors))
    return lock

def _safe_root(path: Path, label: str, *, must_exist=True) -> Path:
    if path.is_symlink() or (must_exist and not path.is_dir()): raise HarnessError(f"{label} must be a real directory")
    spelling=path.expanduser().absolute(); current=Path(spelling.anchor)
    for part in spelling.parent.parts[1:]:
        current/=part
        if current.is_symlink() and current not in {Path('/tmp'),Path('/var')}: raise HarnessError(f"{label} parent must not contain a symlink")
    resolved=spelling.resolve(strict=must_exist)
    if _within(resolved,LIVE_ROOT.resolve()): raise HarnessError("refusing live runtime destination")
    return resolved

def _paths(archives: Path, output: Path) -> tuple[Path,Path]:
    root=_safe_root(archives,"source archive directory")
    if output.exists() or output.is_symlink(): raise HarnessError("refusing existing output")
    destination=_safe_root(output,"output",must_exist=False)
    if _within(destination,root) or _within(root,destination): raise HarnessError("output and archives must not be nested")
    return root,output.expanduser().absolute()

def _archives(lock:dict[str,Any], root:Path) -> dict[str,tuple[Path,Path]]:
    result={}
    for name in COMPONENTS:
        source=lock['sources'][name]; archive=_regular(root/source['archiveFilename'],f"{name} archive"); signature=_regular(root/source['signatureFilename'],f"{name} signature")
        if not _within(archive,root) or not _within(signature,root) or sha256_file(archive)!=source['sha256'] or sha256_file(signature)!=source['signatureSha256']: raise HarnessError(f"{name} offline input checksum does not match lock")
        result[name]=(archive,signature)
    return result

def _extract(lock:dict[str,Any], archives:dict[str,tuple[Path,Path]], dest:Path)->dict[str,Path]:
    dest.mkdir(parents=True); dest=dest.resolve()
    result={}
    for name,(archive,_) in archives.items():
        with tarfile.open(archive,"r:*") as tar:
            members=tar.getmembers()
            for m in members:
                target=(dest/m.name).resolve()
                if m.name.startswith('/') or not _within(target,dest) or m.issym() or m.islnk() or m.isdev(): raise HarnessError(f"unsafe {name} archive member")
            tar.extractall(dest,members=members,filter='data')
        source=dest/lock['sources'][name]['sourceDirectory']
        if source.is_symlink() or not source.is_dir(): raise HarnessError(f"{name} archive source directory missing")
        result[name]=source
    return result

def _run(args:list[str],env:dict[str,str]|None=None, cwd:Path|None=None)->str:
    if any('curl' in a or 'wget' in a or a.startswith(('http:','https:')) for a in args): raise HarnessError('network command prohibited')
    r=subprocess.run(args,capture_output=True,text=True,env=env,cwd=cwd,check=False)
    if r.returncode: raise HarnessError((r.stderr or r.stdout or 'command failed').strip())
    return r.stdout

def _toolchain(lock:dict[str,Any])->dict[str,Any]:
    tools={'compiler':Path('/usr/bin/clang'),'make':Path('/usr/bin/make')}
    for p in tools.values():
        if p.is_symlink() or not p.is_file(): raise HarnessError(f"locked tool is missing or unsafe: {p}")
    pkg=Path(lock['build']['environment']['PKG_CONFIG'])
    if not pkg.is_file() or not _within(pkg.resolve(strict=True),Path('/opt/homebrew/Cellar')): raise HarnessError('locked Homebrew pkg-config tool is missing or unsafe')
    tools['pkgConfig']=pkg.resolve(strict=True)
    sdk=Path(_run(['/usr/bin/xcrun','--sdk','macosx','--show-sdk-path']).strip()); version=_run(['/usr/bin/xcrun','--sdk','macosx','--show-sdk-version']).strip()
    if version!=lock['sdkVersion'] or not sdk.is_dir(): raise HarnessError(f"locked macOS SDK {lock['sdkVersion']} is unavailable")
    return {'sdk':{'path':str(sdk.resolve()),'version':version},'tools':{n:{'path':str(p),'sha256':sha256_file(p),'version':_run([str(p),'--version']).splitlines()[0]} for n,p in tools.items()}}

def _metadata(path:Path,sdk:str)->dict[str,Any]:
    dylib=_regular(path,'dylib'); slices=arm64_macho_slices(dylib)
    if len(slices)!=1 or slices[0].file_type!=6 or slices[0].minimum_macos!=(14,0,0) or slices[0].sdk_macos!=tuple(map(int,sdk.split('.')))+(0,): raise HarnessError('dylib is not a thin ARM64 macOS 14 SDK-pinned dylib')
    ident=[x.strip() for x in _run(['/usr/bin/otool','-D',str(dylib)]).splitlines()[1:] if x.strip()]
    deps=sorted(x.strip().split(' (compatibility version',1)[0] for x in _run(['/usr/bin/otool','-L',str(dylib)]).splitlines()[1:] if x.strip())
    if len(ident)!=1: raise HarnessError('dylib must have exactly one install name')
    return {'architecture':'arm64','minimumMacOS':'14.0.0','sdkMacOS':sdk+'.0','installName':ident[0],'dependencies':[d for d in deps if d!=ident[0]],'sha256':sha256_file(dylib)}

def _rewrite(path:Path, artifact:dict[str,Any], style:str, sdk:str)->dict[str,Any]:
    target=f"{style}/{artifact['destinationFilename']}"; before=_metadata(path,sdk); command=['/usr/bin/install_name_tool','-id',target]
    # Only rewrite build-prefix absolute dylib edges. System dependencies remain exact.
    for dep in before['dependencies']:
        basename=Path(dep).name
        for candidate in artifact.get('_all',[]):
            if basename==candidate['sourceFilename'] or basename==candidate['destinationFilename']:
                command += ['-change',dep,f"{style}/{candidate['destinationFilename']}"]
    _run(command+[str(path)]); norm=_normalize_reproducible_uuid(path); signature=_ad_hoc_sign(path)
    post=_metadata(path,sdk)
    if _RECORD_LOCK and style=='@loader_path':
        _RECORDED[artifact['destinationFilename']]={'runtimeSha256':post['sha256'],
            'normalizedUUID':norm['normalizedUUID'].upper(),
            'dependencies':[d.replace(style+'/','@loader_path/') for d in post['dependencies']]}
    elif post['installName']!=target or post['dependencies'] != [d.replace('@loader_path/',style+'/') for d in artifact['dependencies']] or (style=='@loader_path' and (post['sha256']!=artifact['runtimeSha256'] or norm['normalizedUUID'].upper()!=artifact['normalizedUUID'])): raise HarnessError(f"{path.name} rewrite differs from lock")
    return {'metadata':post,'uuidNormalization':norm,'signature':signature}

def _build(lock:dict[str,Any], sources:dict[str,Path], root:Path, toolchain:dict[str,Any],jobs:int)->Path:
    logical_prefix=Path(lock['build']['logicalInstallPrefix'])
    destdir=root/'destdir'; prefix=destdir/logical_prefix.relative_to('/'); prefix.mkdir(parents=True)
    physical_root=root.resolve()
    for name in COMPONENTS:
        build=root/(name+'-build')
        replacements=(("$BUILD_ROOT_PHYSICAL",str(physical_root)),("$BUILD_DESTDIR",str(destdir)),("$BUILD_PREFIX",str(prefix)),("$BUILD_ROOT",str(root)))
        env=_child_environment(lock['build']['environment'])
        for placeholder,replacement in replacements:
            env={key:value.replace(placeholder,replacement) for key,value in env.items()}
        env['CONFIG_SITE']=str(_dyld_config_site(root,env))
        configure=sources[name]/'configure'
        if configure.is_symlink() or not configure.is_file(): raise HarnessError(f"{name} release configure is missing")
        build.mkdir()
        _run([str(configure),f'--prefix={logical_prefix}',*lock['build']['commonConfigureArguments'],*lock['build']['componentConfigureArguments'][name]],env,build)
        # Autoconf accepts an out-of-tree build, but use the source release configure as locked.
        _run(['/usr/bin/make','-j'+str(jobs)],env,build); _run(['/usr/bin/make','install',f'DESTDIR={destdir}'],env,build)
        _remove_staged_libtool_archives(prefix)
    return prefix

def _dyld_config_site(root:Path, env:dict[str,str])->Path:
    """Re-export the locked DYLD_* paths inside each configure shell.

    configure runs under /bin/sh. With SIP enabled (any normal Mac) dyld strips
    DYLD_* from that SIP-protected shell, so run checks such as nettle's
    GMP_NUMB_BITS could not load the staged libgmp. The shell may still export
    variables it sets itself, so this config.site (sourced by every autoconf
    configure) restores exactly the locked values for the conftests. With SIP
    disabled it re-exports the same values and changes nothing."""
    site=root/'protonmac-dyld.config.site'
    if not site.exists():
        names=('DYLD_LIBRARY_PATH','DYLD_FALLBACK_LIBRARY_PATH')
        site.write_text(''.join(f'export {n}={shlex.quote(env[n])}\n' for n in names if n in env))
    return site

def _remove_staged_libtool_archives(prefix:Path)->None:
    lib=prefix/'lib'
    if lib.is_symlink() or (lib.exists() and not lib.is_dir()): raise HarnessError('staged library directory is unsafe')
    if not lib.exists(): return
    for archive in lib.glob('*.la'):
        _regular(archive,'staged libtool archive').unlink()

def _copy_licenses(lock:dict[str,Any], sources:dict[str,Path], destination:Path)->None:
    for name in COMPONENTS:
        for entry in lock['sources'][name]['licenses']:
            source=_regular(sources[name]/entry['path'],f'{name} license')
            if not _within(source,sources[name]) or sha256_file(source)!=entry['sha256']: raise HarnessError(f'{name} license checksum does not match lock')
            target=destination/name/entry['path']; target.parent.mkdir(parents=True,exist_ok=True); shutil.copyfile(source,target)

def _immutable(root:Path)->None:
    for p in [root,*root.rglob('*')]:
        if p.is_symlink() or not (p.is_dir() or p.is_file()) or (p.is_file() and p.lstat().st_nlink!=1): raise HarnessError('published tree contains unsafe entry')
        p.chmod(0o555 if p.is_dir() else 0o444)

def _manifest(root:Path)->list[dict[str,str]]:
    rows=[]
    for p in sorted(root.rglob('*')):
        if p.is_symlink() or not (p.is_dir() or p.is_file()) or (p.is_file() and p.lstat().st_nlink!=1): raise HarnessError('published tree contains unsafe entry')
        rows.append({'relativePath':str(p.relative_to(root)),'type':'directory' if p.is_dir() else 'file','sha256':'' if p.is_dir() else sha256_file(p)})
    return rows

def _narrow_prefix(source:Path, destination:Path, lock:dict[str,Any])->None:
    (destination/'include').parent.mkdir(parents=True,exist_ok=True)
    shutil.copytree(source/'include',destination/'include',symlinks=False)
    (destination/'lib'/'pkgconfig').mkdir(parents=True)
    for pc in (source/'lib'/'pkgconfig').glob('*.pc'): shutil.copyfile(_regular(pc,'pkgconfig'),destination/'lib'/'pkgconfig'/pc.name)
    for name in ARTIFACTS:
        a=lock['artifacts'][name]; original=_regular(source/'lib'/a['sourceFilename'],'built dylib'); target=destination/'lib'/a['destinationFilename']
        if original != target: shutil.copyfile(original,target)
        shutil.copyfile(destination/'lib'/a['destinationFilename'],destination/'lib'/{'gmp':'libgmp.dylib','gnutls':'libgnutls.dylib','hogweed':'libhogweed.dylib','idn2':'libidn2.dylib','nettle':'libnettle.dylib','tasn1':'libtasn1.dylib','unistring':'libunistring.dylib'}[name])

def _clean_pc(tree:Path, roots:tuple[Path,Path])->None:
    for pc in tree.rglob('*.pc'):
        text=pc.read_text()
        for root in roots: text=text.replace(str(root) + '/lib', '${prefix}/lib').replace(str(root), '${prefix}')
        text=re.sub(r'^prefix=.*$', 'prefix=${pcfiledir}/../..',text,flags=re.M)
        if any(x in text for x in ('/opt/homebrew','/Users/','/private/tmp','/tmp/')): raise HarnessError('published pkgconfig contains build path')
        pc.write_text(text)

def _staged_build_roots(prefix:Path)->tuple[Path,Path]:
    suffix=('destdir','protonmac','wine-tls')
    if not prefix.is_absolute() or prefix.is_symlink() or not prefix.is_dir() or tuple(prefix.parts[-3:])!=suffix: raise HarnessError('staged prefix layout is invalid')
    build_root=prefix.parents[2]
    for directory in (build_root,build_root/'destdir',build_root/'destdir'/'protonmac',prefix):
        if directory.is_symlink() or not directory.is_dir(): raise HarnessError('staged prefix layout is unsafe')
    physical_prefix=prefix.resolve(strict=True)
    physical_root=physical_prefix.parents[2]
    if tuple(physical_prefix.parts[-3:])!=suffix or physical_prefix!=physical_root.joinpath(*suffix): raise HarnessError('staged prefix physical layout is invalid')
    return build_root,physical_root

def _normalize_published_text_paths(tree:Path, staged_prefixes:tuple[Path,Path])->None:
    roots={root for prefix in staged_prefixes for root in _staged_build_roots(prefix)}
    spellings=sorted((str(root) for root in roots),key=len,reverse=True)
    for directory in (tree/'include',tree/'lib'/'pkgconfig'):
        if directory.is_symlink() or not directory.is_dir(): raise HarnessError('published text metadata directory is unsafe')
        for path in directory.rglob('*'):
            if path.is_dir():
                if path.is_symlink(): raise HarnessError('published text metadata contains unsafe entry')
                continue
            text_path=_regular(path,'published text metadata')
            try: text=text_path.read_text(encoding='utf-8')
            except UnicodeDecodeError as exc: raise HarnessError('published text metadata is not UTF-8') from exc
            if '\0' in text: raise HarnessError('published text metadata contains NUL')
            for root in spellings: text=text.replace(root,'/protonmac/wine-tls')
            if any(root in text for root in spellings): raise HarnessError('published text metadata retains build root')
            text_path.write_text(text,encoding='utf-8')

def _peer_comparison_copy(stage:Path, component:str, artifact:dict[str,Any], peer:Path)->tuple[Path,Path]:
    peer_directory=stage/'.peer-runtime'/component; peer_directory.mkdir(parents=True)
    peer_copy=peer_directory/artifact['destinationFilename']; shutil.copyfile(peer,peer_copy)
    return peer_directory,peer_copy

def _publish(lock:dict[str,Any], first:Path, second:Path, archives:dict[str,tuple[Path,Path]], sources:dict[str,Path], output:Path, toolchain:dict[str,Any])->None:
    stage=Path(tempfile.mkdtemp(prefix='.'+output.name+'.tmp-',dir=output.parent))
    try:
        prefix=stage/'prefix'; runtime=stage/'runtime'; signatures=stage/'signatures'; licenses=stage/'licenses'; _narrow_prefix(first,prefix,lock); runtime.mkdir(); signatures.mkdir(); licenses.mkdir()
        all_artifacts=[dict(v) for v in lock['artifacts'].values()]
        transformations=[]
        for name in ARTIFACTS:
            a=dict(lock['artifacts'][name]); a['_all']=all_artifacts
            source=_regular(first/'lib'/a['sourceFilename'],f'built {name}'); peer=_regular(second/'lib'/a['sourceFilename'],f'second built {name}')
            dest=runtime/a['destinationFilename']; shutil.copyfile(source,dest); pre=_metadata(dest,lock['sdkVersion']); rewritten=_rewrite(dest,a,'@loader_path',lock['sdkVersion'])
            if _RECORD_LOCK: lock['artifacts'][name].update(_RECORDED.get(a['destinationFilename'],{})); a.update(_RECORDED.get(a['destinationFilename'],{}))
            transformations.append({'component':name,'preRewrite':pre,'postRewrite':rewritten['metadata'],'signature':rewritten['signature']})
            # Independently normalized closures must converge before publication.
            peer_directory,peer_copy=_peer_comparison_copy(stage,name,a,peer); _rewrite(peer_copy,a,'@loader_path',lock['sdkVersion'])
            if dest.read_bytes()!=peer_copy.read_bytes(): raise HarnessError(f'independent {name} runtime builds are not byte-identical')
            _regular(peer_copy,'peer runtime comparison copy').unlink(); peer_directory.rmdir()
            # Prefix copies use linker-safe @rpath form.
            p=prefix/'lib'/a['destinationFilename']; _rewrite(p,a,'@rpath',lock['sdkVersion'])
            linker=prefix/'lib'/a['destinationFilename']
            if linker != p: shutil.copyfile(p,linker)
            # Wine's configure probes the traditional unversioned linker names.
            unversioned={'gmp':'libgmp.dylib','gnutls':'libgnutls.dylib','hogweed':'libhogweed.dylib','idn2':'libidn2.dylib','nettle':'libnettle.dylib','tasn1':'libtasn1.dylib','unistring':'libunistring.dylib'}[name]
            shutil.copyfile(p,prefix/'lib'/unversioned)
        (stage/'.peer-runtime').rmdir()
        # Normalize a separately published-prefix candidate as well.  This
        # catches hidden absolute paths and non-deterministic install output.
        second_prefix=stage/'.second-prefix'; _narrow_prefix(second,second_prefix,lock)
        for name in ARTIFACTS:
            a=dict(lock['artifacts'][name]); a['_all']=all_artifacts
            p=second_prefix/'lib'/a['destinationFilename']; _rewrite(p,a,'@rpath',lock['sdkVersion'])
            if p.name!=a['destinationFilename']: shutil.copyfile(p,second_prefix/'lib'/a['destinationFilename'])
            shutil.copyfile(p,second_prefix/'lib'/({'gmp':'libgmp.dylib','gnutls':'libgnutls.dylib','hogweed':'libhogweed.dylib','idn2':'libidn2.dylib','nettle':'libnettle.dylib','tasn1':'libtasn1.dylib','unistring':'libunistring.dylib'}[name]))
        _clean_pc(prefix,(first,second)); _clean_pc(second_prefix,(first,second))
        _normalize_published_text_paths(prefix,(first,second)); _normalize_published_text_paths(second_prefix,(first,second))
        if _manifest(prefix)!=_manifest(second_prefix): raise HarnessError('independent published prefixes are not byte-identical')
        shutil.rmtree(second_prefix)
        for name in COMPONENTS:
            sig=archives[name][1]; shutil.copyfile(sig,signatures/sig.name)
        _copy_licenses(lock,sources,licenses); shutil.copyfile(DEFAULT_LOCK,stage/EMBEDDED_LOCK)
        evidence={'schemaVersion':1,'kind':'protonmac-wine-tls-dependency-evidence','stage':'build-input','deployable':False,'lock':{'relativePath':EMBEDDED_LOCK,'sha256':sha256_file(stage/EMBEDDED_LOCK)},'sources':{n:{k:lock['sources'][n][k] for k in ('version','url','archiveFilename','sha256','signatureFilename','signatureSha256')} for n in COMPONENTS},'signatures':{n:{'filename':lock['sources'][n]['signatureFilename'],'sha256':lock['sources'][n]['signatureSha256'],'retained':True,'cryptographicallyVerified':False,'reason':'no-openpgp-verifier'} for n in COMPONENTS},'licenses':_manifest(licenses),'toolchain':toolchain,'buildContract':lock['build'],'runtimeTransformations':transformations,'runtimeTransformationSha256':_canonical(transformations),'prefixManifest':_manifest(prefix)}
        (stage/EVIDENCE).write_text(json.dumps(evidence,indent=2,sort_keys=True)+'\n'); _immutable(stage)
        if output.exists() or output.is_symlink(): raise HarnessError('output appeared during publication')
        os.rename(stage,output)
    except Exception:
        shutil.rmtree(stage,ignore_errors=True); raise

def _validate_immutable(root:Path)->None:
    for p in [root,*root.rglob('*')]:
        if p.is_symlink() or not (p.is_dir() or p.is_file()) or (p.is_file() and p.lstat().st_nlink!=1): raise HarnessError('published output contains unsafe entry')
        if p.stat().st_mode & 0o222: raise HarnessError('published output is writable')

def _verify_runtime(path:Path, item:dict[str,Any], sdk:str)->None:
    if stat.S_IMODE(path.lstat().st_mode)!=0o444 or path.lstat().st_nlink!=1: raise HarnessError('runtime dylib mode or link count differs')
    meta=_metadata(path,sdk); payload,offset,_,_=_macho_uuid_layout(path)
    if meta['sha256']!=item['runtimeSha256'] or meta['installName']!=item['installName'] or meta['dependencies']!=item['dependencies'] or _format_uuid(payload[offset:offset+16])!=item['normalizedUUID']: raise HarnessError('runtime artifact differs from lock')
    _run(['/usr/bin/codesign','--verify','--strict',str(path)])
    probe=subprocess.run(['/usr/bin/codesign','-d','--verbose=4',str(path)],capture_output=True,text=True,check=False)
    detail=probe.stderr or probe.stdout
    if 'Signature=adhoc' not in detail: raise HarnessError('runtime dylib is not ad-hoc signed')

def _signature(path:Path)->dict[str,Any]:
    probe=subprocess.run(['/usr/bin/codesign','-d','--verbose=4',str(path)],capture_output=True,text=True,check=False)
    detail=probe.stderr or probe.stdout; match=re.search(r'^CDHash=([0-9a-f]+)$',detail,re.M)
    if probe.returncode or 'Signature=adhoc' not in detail or not match: raise HarnessError('runtime dylib is not ad-hoc signed')
    return {'kind':'adhoc','timestamp':False,'cdhash':match.group(1)}

def _validate_transformations(evidence:dict[str,Any], runtime:Path, lock:dict[str,Any])->None:
    rows=evidence['runtimeTransformations']
    if not isinstance(rows,list) or evidence.get('runtimeTransformationSha256')!=_canonical(rows): raise HarnessError('runtime transformation digest differs')
    by={row.get('component'):row for row in rows if isinstance(row,dict)}
    if set(by)!=set(ARTIFACTS) or len(by)!=len(rows): raise HarnessError('runtime transformations are incomplete')
    for name in ARTIFACTS:
        row=by[name]; item=lock['artifacts'][name]; path=runtime/item['destinationFilename']
        metadata_keys={'architecture','minimumMacOS','sdkMacOS','installName','dependencies','sha256'}
        if set(row)!={'component','preRewrite','postRewrite','signature'} or not isinstance(row['preRewrite'],dict) or set(row['preRewrite'])!=metadata_keys: raise HarnessError('runtime transformation shape differs')
        _verify_runtime(_regular(path,'runtime dylib'),item,lock['sdkVersion'])
        expected=_metadata(path,lock['sdkVersion'])
        if row['postRewrite']!=expected or row['signature']!=_signature(path): raise HarnessError('runtime transformation record differs')

def validate_output(output:Path, repository_lock:Path=DEFAULT_LOCK)->list[str]:
    try:
        root=_safe_root(output,'output'); lock=_load_lock(repository_lock); expected={'prefix','runtime','licenses','signatures',EMBEDDED_LOCK,EVIDENCE}
        if {p.name for p in root.iterdir()}!=expected: raise HarnessError('output contains unexpected top-level entries')
        embedded=_regular(root/EMBEDDED_LOCK,'embedded lock')
        if sha256_file(embedded)!=sha256_file(DEFAULT_LOCK): raise HarnessError('embedded lock differs')
        evidence=json.loads(_regular(root/EVIDENCE,'evidence').read_text())
        required={'schemaVersion','kind','stage','deployable','lock','sources','signatures','licenses','toolchain','buildContract','runtimeTransformations','runtimeTransformationSha256','prefixManifest'}
        identity={'schemaVersion':1,'kind':'protonmac-wine-tls-dependency-evidence','stage':'build-input','deployable':False}
        expected_sources={n:{k:lock['sources'][n][k] for k in ('version','url','archiveFilename','sha256','signatureFilename','signatureSha256')} for n in COMPONENTS}
        if set(evidence)!=required or any(evidence.get(k)!=v for k,v in identity.items()) or evidence['lock']!={'relativePath':EMBEDDED_LOCK,'sha256':sha256_file(embedded)} or evidence['sources']!=expected_sources or evidence['buildContract']!=lock['build'] or evidence['toolchain']!=_toolchain(lock): raise HarnessError('evidence binding differs')
        signatures=evidence.get('signatures',{})
        if set(signatures)!=set(COMPONENTS): raise HarnessError('signature evidence differs')
        for n in COMPONENTS:
            s=signatures[n]; source=lock['sources'][n]; p=_regular(root/'signatures'/source['signatureFilename'],'signature')
            if {q.name for q in (root/'signatures').iterdir()}!={lock['sources'][x]['signatureFilename'] for x in COMPONENTS} or sha256_file(p)!=source['signatureSha256'] or s!={'filename':source['signatureFilename'],'sha256':source['signatureSha256'],'retained':True,'cryptographicallyVerified':False,'reason':'no-openpgp-verifier'}: raise HarnessError('signature evidence differs')
            for license_entry in source['licenses']:
                license_path=_regular(root/'licenses'/n/license_entry['path'],'license')
                if sha256_file(license_path)!=license_entry['sha256']: raise HarnessError('license differs from lock')
        expected_licenses={str(Path(n)/entry['path']) for n in COMPONENTS for entry in lock['sources'][n]['licenses']}
        if {str(p.relative_to(root/'licenses')) for p in (root/'licenses').rglob('*') if p.is_file()}!=expected_licenses: raise HarnessError('licenses contain unexpected files')
        runtime=root/'runtime'
        if {p.name for p in runtime.iterdir()}!={lock['artifacts'][a]['destinationFilename'] for a in ARTIFACTS}: raise HarnessError('runtime contains unexpected files')
        if evidence['licenses']!=_manifest(root/'licenses') or evidence['prefixManifest']!=_manifest(root/'prefix'): raise HarnessError('evidence manifest differs')
        for a in ARTIFACTS:
            item=lock['artifacts'][a]; p=_regular(runtime/item['destinationFilename'],'runtime dylib'); _verify_runtime(p,item,lock['sdkVersion'])
            if any(token in p.read_bytes() for token in (b'/opt/homebrew',b'/Users/',b'/private/tmp',b'/tmp/')): raise HarnessError('runtime contains build path')
        linker_names={'libgmp.dylib','libgnutls.dylib','libhogweed.dylib','libidn2.dylib','libnettle.dylib','libtasn1.dylib','libunistring.dylib'}
        prefix=root/'prefix'; lib=prefix/'lib'; destinations={lock['artifacts'][x]['destinationFilename'] for x in ARTIFACTS}
        if {p.name for p in prefix.iterdir()}!={'include','lib'} or not (prefix/'include').is_dir() or {p.name for p in lib.iterdir()} != {'pkgconfig',*destinations,*linker_names}: raise HarnessError('prefix layout is insufficient for Wine configure')
        _validate_transformations(evidence,runtime,lock)
        _smoke(runtime)
        _validate_immutable(root)
    except (HarnessError,OSError,json.JSONDecodeError) as exc: return [str(exc)]
    return []

def _product(root:Path, relative:Path)->Path:
    p=root/relative
    ancestors=[root, *[root.joinpath(*relative.parts[:i]) for i in range(1,len(relative.parts)+1)]]
    if not _within(p.resolve(strict=False),root) or any(x.is_symlink() for x in ancestors if x.exists()): raise HarnessError('Wine destination contains a symlink or escapes')
    return p

def _smoke(runtime:Path)->None:
    old=os.environ.get('DYLD_LIBRARY_PATH'); os.environ['DYLD_LIBRARY_PATH']=str(runtime)
    try:
        lib=ctypes.CDLL(str(runtime/'libgnutls.30.dylib')); lib.gnutls_check_version.restype=ctypes.c_char_p
        if lib.gnutls_check_version(None)!=b'3.8.13' or lib.gnutls_global_init()!=0: raise HarnessError('gnutls runtime smoke failed')
    finally:
        if old is None: os.environ.pop('DYLD_LIBRARY_PATH',None)
        else: os.environ['DYLD_LIBRARY_PATH']=old

def validate_wine_runtime_dependencies(wine_install:Path,repository_lock:Path=DEFAULT_LOCK)->list[str]:
    try:
        root=_safe_root(wine_install,'Wine install'); lock=_load_lock(repository_lock); runtime=_product(root,WINE_RUNTIME_RELATIVE); provenance=_product(root,WINE_PROVENANCE_RELATIVE); licenses=_product(root,WINE_LICENSE_RELATIVE)
        if not runtime.is_dir() or not provenance.is_dir() or not licenses.is_dir(): raise HarnessError('Wine TLS runtime, provenance, or licenses missing')
        if {p.name for p in runtime.iterdir()} & {lock['artifacts'][a]['destinationFilename'] for a in ARTIFACTS} != {lock['artifacts'][a]['destinationFilename'] for a in ARTIFACTS}: raise HarnessError('installed runtime dependencies are missing')
        if set(p.name for p in provenance.iterdir()) != {EMBEDDED_LOCK,EVIDENCE,'signatures'}: raise HarnessError('installed provenance contains unexpected entries')
        if sha256_file(_regular(provenance/EMBEDDED_LOCK,'installed lock'))!=sha256_file(DEFAULT_LOCK): raise HarnessError('installed lock differs')
        evidence=json.loads(_regular(provenance/EVIDENCE,'installed evidence').read_text())
        expected_signatures={n:{'filename':lock['sources'][n]['signatureFilename'],'sha256':lock['sources'][n]['signatureSha256'],'retained':True,'cryptographicallyVerified':False,'reason':'no-openpgp-verifier'} for n in COMPONENTS}
        required={'schemaVersion','kind','stage','deployable','lock','sources','signatures','licenses','toolchain','buildContract','runtimeTransformations','runtimeTransformationSha256','prefixManifest'}
        expected_sources={n:{k:lock['sources'][n][k] for k in ('version','url','archiveFilename','sha256','signatureFilename','signatureSha256')} for n in COMPONENTS}
        identity={'schemaVersion':1,'kind':'protonmac-wine-tls-dependency-evidence','stage':'build-input','deployable':False}
        if set(evidence)!=required or any(evidence.get(k)!=v for k,v in identity.items()) or evidence.get('sources')!=expected_sources or evidence.get('signatures')!=expected_signatures or evidence.get('lock')!={'relativePath':EMBEDDED_LOCK,'sha256':sha256_file(provenance/EMBEDDED_LOCK)} or evidence.get('buildContract')!=lock['build'] or not isinstance(evidence.get('toolchain'),dict): raise HarnessError('installed evidence differs')
        for n in COMPONENTS:
            source=lock['sources'][n]
            if sha256_file(_regular(provenance/'signatures'/source['signatureFilename'],'installed signature'))!=source['signatureSha256']: raise HarnessError('installed signature differs')
            for entry in source['licenses']:
                if sha256_file(_regular(licenses/n/entry['path'],'installed license'))!=entry['sha256']: raise HarnessError('installed license differs')
        expected_licenses={str(Path(n)/entry['path']) for n in COMPONENTS for entry in lock['sources'][n]['licenses']}
        if {str(p.relative_to(licenses)) for p in licenses.rglob('*') if p.is_file()}!=expected_licenses: raise HarnessError('installed licenses contain unexpected files')
        if evidence.get('licenses')!=_manifest(licenses): raise HarnessError('installed license evidence differs')
        for a in ARTIFACTS:
            item=lock['artifacts'][a]; path=_regular(runtime/item['destinationFilename'],'installed runtime dylib')
            _verify_runtime(path,item,lock['sdkVersion'])
        _validate_transformations(evidence,runtime,lock)
        # The shared Wine directory intentionally also contains executable
        # Wine modules and remains installable by the outer build.  Only this
        # closure's seven files are required to be 0444 above; provenance and
        # license subtrees are wholly owned here and can be recursively sealed.
        _smoke(runtime); _validate_immutable(provenance); _validate_immutable(licenses)
    except (HarnessError,OSError) as exc: return [str(exc)]
    return []

def install_wine_runtime_dependencies(materialization:Path,wine_install:Path,repository_lock:Path=DEFAULT_LOCK)->None:
    errors=validate_output(materialization,repository_lock)
    if errors: raise HarnessError('materialization validation failed: '+'; '.join(errors))
    root=_safe_root(wine_install,'Wine install'); lock=_load_lock(repository_lock); runtime=_product(root,WINE_RUNTIME_RELATIVE); provenance=_product(root,WINE_PROVENANCE_RELATIVE); licenses=_product(root,WINE_LICENSE_RELATIVE)
    if not runtime.is_dir(): raise HarnessError('Wine install lacks safe ARM64 Unix library directory')
    destinations=[runtime/lock['artifacts'][a]['destinationFilename'] for a in ARTIFACTS]
    if provenance.exists() or licenses.exists() or any(p.exists() or p.is_symlink() for p in destinations): raise HarnessError('Wine install already contains TLS dependency destination')
    copied=[]
    try:
        for p in destinations: shutil.copyfile(materialization/'runtime'/p.name,p); p.chmod(0o444); copied.append(p)
        shutil.copytree(materialization/'licenses',licenses,symlinks=False); shutil.copytree(materialization/'signatures',provenance/'signatures',symlinks=False)
        for n in (EMBEDDED_LOCK,EVIDENCE): shutil.copyfile(materialization/n,provenance/n)
        _immutable(provenance); _immutable(licenses)
        errors=validate_wine_runtime_dependencies(root,repository_lock)
        if errors: raise HarnessError('installed Wine TLS validation failed: '+'; '.join(errors))
    except Exception:
        for p in destinations:
            if p.exists() and p.lstat().st_nlink==1: p.unlink()
        for p in (provenance,licenses):
            if p.exists() and not p.is_symlink():
                for child in sorted(p.rglob('*'),key=lambda value:len(value.parts),reverse=True): child.chmod(0o755 if child.is_dir() else 0o644)
                p.chmod(0o755); shutil.rmtree(p,ignore_errors=True)
        raise

def main()->int:
    parser=argparse.ArgumentParser(); parser.add_argument('--source-archive-directory',type=Path); parser.add_argument('--output',type=Path); parser.add_argument('--jobs',type=int,default=os.cpu_count() or 1); parser.add_argument('--lock',type=Path,default=DEFAULT_LOCK); parser.add_argument('--validate',action='store_true'); parser.add_argument('--emit-lock',type=Path); parser.add_argument('--install-wine-runtime',type=Path); parser.add_argument('--validate-wine-runtime',type=Path); a=parser.parse_args()
    modes=sum(bool(x) for x in (a.validate,a.install_wine_runtime,a.validate_wine_runtime))
    if modes>1: parser.error('modes are mutually exclusive')
    if a.install_wine_runtime:
        if not a.output or a.source_archive_directory: parser.error('--install-wine-runtime requires --output')
        install_wine_runtime_dependencies(a.output,a.install_wine_runtime,a.lock); return 0
    if a.validate_wine_runtime:
        if a.output or a.source_archive_directory: parser.error('--validate-wine-runtime validates only a Wine install')
        errors=validate_wine_runtime_dependencies(a.validate_wine_runtime,a.lock); print(json.dumps({'valid':not errors,'errors':errors})); return 0 if not errors else 1
    if a.validate:
        if not a.output or a.source_archive_directory: parser.error('--validate requires --output')
        errors=validate_output(a.output,a.lock); print(json.dumps({'valid':not errors,'errors':errors})); return 0 if not errors else 1
    if not a.output or not a.source_archive_directory or a.jobs<1: parser.error('--source-archive-directory and positive --jobs are required')
    global _RECORD_LOCK
    _RECORD_LOCK = a.emit_lock is not None
    lock=_load_lock(a.lock); archives_root,output=_paths(a.source_archive_directory,a.output); archives=_archives(lock,archives_root); toolchain=_toolchain(lock)
    with tempfile.TemporaryDirectory(prefix='protonmac-wine-tls-',dir=output.parent) as temp:
        t=Path(temp)
        build_one=t/'build-one'; source1=_extract(lock,archives,build_one/'sources'); first=_build(lock,source1,build_one,toolchain,a.jobs)
        build_two=t/'build-two'; source2=_extract(lock,archives,build_two/'sources'); second=_build(lock,source2,build_two,toolchain,a.jobs)
        _publish(lock,first,second,archives,source1,output,toolchain)
    if _RECORD_LOCK:
        a.emit_lock.write_text(json.dumps(lock,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"emittedLock":str(a.emit_lock)},indent=2))
    return 0

if __name__=='__main__':
    try: raise SystemExit(main())
    except HarnessError as exc: print(f'error: {exc}',file=sys.stderr); raise SystemExit(2)
