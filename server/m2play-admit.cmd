@echo off
rem Windows start of m2play-admit for --admit cmd:<this file> (the companion starts the program without a shell).
where py >nul 2>nul
if %errorlevel%==0 (py -3 -I "%~dp0m2play-admit" %*) else (python -I "%~dp0m2play-admit" %*)
exit /b %errorlevel%
