<p align="left"><img src = "./images/INU.png"  width=40%></p>

# Keycloak 기반 SSO 전자투표 및 실시간 개표 시스템

**암호와 인증** 실습 프로젝트로, Keycloak 중앙 인증 서버와 Google OAuth 2.0(OIDC) 연동을 통해 두 개의 독립된 웹 서비스 간 Single Sign-On(SSO)을 구현하고, RSA-2048 비대칭키 암호화 및 SHA-256 해시를 적용한 전자투표 시스템입니다.

## 시스템 구성
* **Keycloak IdP (`localhost:8080`)**: `SSO-login` Realm 및 Google IdP 브로커 연동, 통합 세션 및 JWT 토큰 발급
* **서비스 A · Vote-Box (`localhost:9000`)**: Keycloak SSO 인증 기반 1인 1투표 전자투표소, RSA 공개키(`public.pem`) 암호화 및 SHA-256 투표 영수증 해시 발급
* **서비스 B · Vote-Result (`localhost:9001`)**: SSO 무중단 자동 로그인 연동 실시간 개표소, RSA 개인키(`private.pem`) 복호화 및 득표율 집계

## 실행 방법
1. `docker-compose up -d`로 Keycloak 컨테이너 실행
2. `ClientA`, `ClientB` 폴더 각각에서 `npm install` 후 `.env` 설정 및 `node app.js` 실행
