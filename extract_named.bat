@echo off
if "%~2"=="" (
 echo Uso: extract_named.bat "MIB_EN.hvp" "PASTA_DO_JOGO"
 pause
 exit /b 1
)
python "%~dp0hvp_tool.py" extract-named "%~1" "%~2"
pause
