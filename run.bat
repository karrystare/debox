@echo off
rem Open the debox notebook with this folder as the debox home.
rem Run it from your work folder (not from inside the debox source tree):
rem   C:\path\to\debox\run.bat
rem DEBOX_HOME is the current folder; temp files go to .\temp in it.
setlocal
set "DEBOX_SRC=%~dp0"
set "DEBOX_HOME=%CD%"
set "TEMP=%CD%\temp"
set "TMP=%TEMP%"
set "TMPDIR=%TEMP%"
if not exist "%TEMP%" mkdir "%TEMP%"
uv run --project "%DEBOX_SRC%." --extra data --extra notebook debox notebook --wait
exit /b %ERRORLEVEL%
