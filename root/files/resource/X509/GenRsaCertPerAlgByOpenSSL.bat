@echo off
rem NOTE: keep this file pure ASCII. cmd.exe reads a batch file by byte offset, so non-ASCII text
rem       can break lines depending on the console code page (root/11_CODING.md section 4. #342).
rem
rem Create the RSA signing key of this deployment for one JWS alg (#571).
rem RFC 8725 section 3.1: each key MUST be used with exactly one algorithm. So this deployment
rem has one RSA key per alg: RS256 is SHA256RSA_Server.pfx (RsaPfxFilePath), and
rem RS384 / RS512 / PS256 / PS384 / PS512 are <alg>_Server.pfx (Rs384PfxFilePath ... Ps512PfxFilePath).
rem
rem It does not ask (the subject and the pfx password are fixed).
rem This key is for E2E and development only. Do not use it in production (the password is written here).
rem
rem Usage: GenRsaCertPerAlgByOpenSSL.bat <alg>   (alg: RS384 RS512 PS256 PS384 PS512. pfx password: test)
rem   Output: <alg>_Server.cer / .pfx

setlocal
set NAME=%1
if "%NAME%"=="" (
  echo Usage: GenRsaCertPerAlgByOpenSSL.bat RS384^|RS512^|PS256^|PS384^|PS512
  exit /b 1
)

openssl genrsa -out %NAME%-private-key.pem 2048
openssl req -new -key %NAME%-private-key.pem -subj "/CN=x" -out %NAME%.csr
openssl x509 -in %NAME%.csr -days 365000 -req -signkey %NAME%-private-key.pem -out %NAME%_Server.cer
openssl pkcs12 -export -inkey %NAME%-private-key.pem -in %NAME%_Server.cer -passout pass:test -out %NAME%_Server.pfx

del %NAME%-private-key.pem
del %NAME%.csr
endlocal

rem After creating the keys, recreate JwkSet.json (CommandLineTools/CreateJwkSetJson. It appends only).
