# PKWARE strong encryption samples (SecureZIP)

From Gildas Lormeau's [zip.js](https://github.com/gildas-lormeau/zip.js) test data (`tests/data/`, commit
`4d6a9fe65d7c5eacd59c9db7962287aa063f0080`); its tests describe them as made with PKWARE's SecureZIP, password
`lorem.txt`. BSD 3-Clause licence: [LICENSE-zip.js](LICENSE-zip.js). Used unchanged.

| File | What it holds |
|---|---|
| lorem-secure.zip, -aes128.zip, -aes192.zip | lorem.txt, deflated, AES-256, -128, -192 |
| lorem-secure-store.zip | stored, AES-256 |
| lorem-secure-deflate64.zip | Deflate64 under AES-256 (decrypts; Deflate64 itself is not decompressed by cdexp) |
| lorem-secure-mixed.zip | a plain member, a strongly encrypted one and a ZipCrypto one |
| lorem-secure-full.zip, -full-small.zip | the central directory encrypted too (local headers masked) |
| lorem-secure-traditional.zip | ZipCrypto only (SecureZIP declines to encrypt the directory then) |
