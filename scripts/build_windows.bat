@echo off
setlocal
REM Build Windows x64 casvfs.dll, casvfs.lib and casvfs_ingest.exe using MSVC + CMake
python "%~dp0build_all.py" --target windows --arch x64 %*
if errorlevel 1 exit /b 1
endlocal
