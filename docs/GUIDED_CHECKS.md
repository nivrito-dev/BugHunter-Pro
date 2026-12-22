# Guided / UNKNOWN sector guide

UNKNOWN mane vul na. Mane auto proman pawa jay nai, tai report-e
UNKNOWN thake. Niche karon onujayi vag kora holo.

## 1. Env dile auto hobe: 37 IDOR/BOLA

Nijer toiri 2 ta test account lagbe (A ar B). Onner account na.

1. Browser-e account A diye login kore, nijer ekta object page
   kholo (jemon /orders/123 ba /profile/5). URL ta BH_IDOR_URL.
2. Browser DevTools > Application/Storage > Cookies theke
   session cookie nao. Format: name=value
   Ekadhik hole: name1=value1; name2=value2
3. Account B diyeo eki vabe cookie nao.
4. Chalao:

   BH_IDOR_URL="https://site.com/orders/123" \
   BH_COOKIE_A="session=AAA" \
   BH_COOKIE_B="session=BBB" \
   python3 final.py

   Tarpor menu theke 37, mode 1, domain, y.
   Premium full scan-eo eki env kaj korbe (61).

SABDHAN: cookie mane login er chabi. Karo sathe share koro na,
git-e commit koro na, screenshot-e dekhio na. Kaj sheshe
logout kore session batil kore dao.

## 2. Homepage-e jinish thakle auto hobe

Egulo env na, target site-er upor nirbhor kore. Homepage-e
form/cookie/endpoint na thakle UNKNOWN thakbe, etai savabik.

- 35 CSRF: homepage-e POST form lagbe
- 38 Authentication: login form lagbe
- 39 Session: site cookie set korle check hobe
- 40 JWT/OAuth: JWT ba OAuth link lagbe
- 41 Reset & 2FA: reset link lagbe
- 43 File Upload: upload form lagbe
- 50 GraphQL: GraphQL endpoint lagbe

Client site-e egulor onekguloi nije nije auto hoye jabe.
example.com-e form nai bole UNKNOWN, eta tool-er vul na.

## 3. Safety-r karone ichha korei guided (auto hobe na)

Egulo payload/write/brute-force type test. Tool egulo pathay na.
Report-er UNKNOWN note-e ki manually dekhte hobe lekha thake.

- 34 Stored XSS: content post kora write, auto na
- 38 Default credentials / lockout: login attempt kora hoy na
- 39 Session fixation: nijer account-e login/logout diye dekho
- 41 Reset token/OTP: lomba/random, expiry, ekbar use kina
- 42 Rate limiting: flood test kora hoy na
- 43 Upload execution: harmless .txt diye, shell kokhono na
- 44 Command injection: payload chalano hoy na, code review
- 45 XXE: entity payload pathano hoy na, parser config dekho
- 46 RFI: remote include test hoy na, config dekho
- 49 Mass assignment: privilege change try na kore code review
- 51 WebSocket origin: cross-origin connect guided verify
- 55 Race condition: coupon/balance manually, burst pathano hoy na
- 58 Request smuggling: payload hoy na, CL/TE config review
- 59 Deserialization: payload hoy na, indicator thakle code review

## Abar chalano

Alada sector nai. Je sector UNKNOWN, sei number diyei abar chalao
(jemon 37). Kintu karon na bodlale result-o bodlabe na:
env/form/endpoint jog kore tarpor chalate hobe.
