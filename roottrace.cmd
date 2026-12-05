@echo off
rem Same entry point as START.bat, exposed under the product name so it can be
rem used from a shell: roottrace doctor
setlocal
set "RT_ROOT=%~dp0"
set "ROOTTRACE_HOME=%RT_ROOT%data"

if exist "%RT_ROOT%runtime\node.exe" (
  "%RT_ROOT%runtime\node.exe" --disable-warning=ExperimentalWarning "%RT_ROOT%bin\roottrace.mjs" %*
  set "RT_CODE=%ERRORLEVEL%"
  goto :done
)

if exist "%RT_ROOT%bin\roottrace.exe" (
  "%RT_ROOT%bin\roottrace.exe" %*
  set "RT_CODE=%ERRORLEVEL%"
  goto :done
)

where node >nul 2>&1
if not errorlevel 1 (
  node --disable-warning=ExperimentalWarning "%RT_ROOT%bin\roottrace.mjs" %*
  set "RT_CODE=%ERRORLEVEL%"
  goto :done
)

echo ROOTTRACE: no runtime found. Re-copy the folder or install Node.js 22.5+.
set "RT_CODE=127"

:done
endlocal & exit /b %RT_CODE%
