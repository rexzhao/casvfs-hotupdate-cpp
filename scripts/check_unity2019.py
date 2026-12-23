"""Compile the bindings with Unity 2019.4's Windows editor and Android modules."""
from pathlib import Path
import subprocess
import sys
import tempfile

data = Path(sys.argv[1])
if sys.platform == 'msys':
    data = Path(subprocess.check_output(['cygpath', '-m', data], text=True).strip())
android = data / 'PlaybackEngines/AndroidPlayer'
root = Path(__file__).resolve().parents[1]
src = root / 'examples/unity_csharp'
sources = [*sorted(src.glob('*.cs')), root / 'tests/unity/StreamReadTests.cs']
defines = 'UNITY_ANDROID,UNITY_2019_4_OR_NEWER,UNITY_2019_1_OR_NEWER,UNITY_2018_1_OR_NEWER'

with tempfile.TemporaryDirectory() as out:
    for target in ('editor', 'mono', 'il2cpp'):
        editor = target == 'editor'
        managed = data / 'Managed/UnityEngine' if editor else android / 'Variations' / target / 'Managed'
        subprocess.run([
            data / 'Tools/Roslyn/csc.exe', '-nologo', '-noconfig', '-target:library',
            '-nostdlib', '-unsafe', '-langversion:7.3',
            '-define:' + defines + (',UNITY_EDITOR' if editor else ''),
            f'-out:{target}.dll',
            f'-reference:{data}/NetStandard/compat/2.0.0/shims/netfx/mscorlib.dll',
            f'-reference:{data}/NetStandard/ref/2.0.0/netstandard.dll',
            f'-reference:{managed}/UnityEngine.CoreModule.dll',
            f'-reference:{managed}/UnityEngine.AndroidJNIModule.dll',
            *sources,
        ], cwd=out, check=True)
        print(f'cs-check: Unity 2019.4 {target} compile OK', flush=True)

    subprocess.run([android / 'OpenJDK/bin/javac.exe', '-d', out,
                    src / 'Plugins/Android/CasVfsBridge.java'], check=True)
    print('cs-check: Unity 2019.4 Android Java plugin compile OK')
