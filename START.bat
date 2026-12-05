@echo off
rem ROOTTRACE portable launcher.
rem
rem Double-click this file to start the app, or pass a subcommand:
rem   START.bat scan "C:\path\to\project"
rem   START.bat doctor
rem
rem Everything stays on this drive: the database and reports live in .\data.
setlocal
set "RT_ROOT=%~dp0"
set "ROOTTRACE_HOME=%RT_ROOT%data"
if not exist "%RT_ROOT%data" mkdir "%RT_ROOT%data" >nul 2>&1

rem The bundled Node runtime is the primary entry point: it is signed by the
rem Node.js project and therefore never blocked by Application Control policies
rem that reject freshly built, unsigned binaries.
if exist "%RT_ROOT%runtime\node.exe" (
  "%RT_ROOT%runtime\node.exe" --disable-warning=ExperimentalWarning "%RT_ROOT%bin\roottrace.mjs" %*
  set "RT_CODE=%ERRORLEVEL%"
  goto :done
)

rem Optional native launcher, produced by `npm run build:cli`. Only reached when
rem the bundled runtime is absent.
if exist "%RT_ROOT%bin\roottrace.exe" (
  "%RT_ROOT%bin\roottrace.exe" %*
  set "RT_CODE=%ERRORLEVEL%"
  goto :done
)

rem Last resort: a Node.js already installed on this machine.
where node >nul 2>&1
if not errorlevel 1 (
  node --disable-warning=ExperimentalWarning "%RT_ROOT%bin\roottrace.mjs" %*
  set "RT_CODE=%ERRORLEVEL%"
  goto :done
)

echo ROOTTRACE: no runtime found.
echo Expected "%RT_ROOT%runtime\node.exe".
echo Re-copy the ROOTTRACE folder to this drive, or install Node.js 22.5 or newer.
set "RT_CODE=127"

:done
endlocal & exit /b %RT_CODE%
