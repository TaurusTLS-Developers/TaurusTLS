# OpenSSL parameter corrections for Delphi and Free Pascal

Several users reported confusion about how to pass buffers and other arguments when adapting OpenSSL C examples to Delphi and Free Pascal. We updated the TaurusTLS declarations to match the OpenSSL C headers more closely and make it clearer when to pass a value, a pointer, or the address of a pointer.

When upgrading, use the tables below to check your calls and callback declarations. For example, if you previously passed `Buffer[0]` to `BIO_read`, pass `@Buffer[0]` for a nonempty buffer.

**Bold** marks changed or added parameters and return types. The same signatures apply to dynamic and static bindings.

## `TaurusTLSHeaders_bio.pas`

| Old declaration | New declaration |
| --- | --- |
| `BIO_new_mem_buf: function(const buf; len: TIdC_INT): PBIO; cdecl;` | <code>BIO_new_mem_buf: function(<strong>const buf: Pointer</strong>; len: TIdC_INT): PBIO; cdecl;</code> |
| `BIO_set_callback_arg: procedure(var b: PBIO; arg: PIdAnsiChar); cdecl;` | <code>BIO_set_callback_arg: procedure(<strong>b: PBIO</strong>; arg: PIdAnsiChar); cdecl;</code> |
| `BIO_read: function(b: PBIO; var data; dlen: TIdC_INT): TIdC_INT; cdecl;` | <code>BIO_read: function(b: PBIO; <strong>data: Pointer</strong>; dlen: TIdC_INT): TIdC_INT; cdecl;</code> |
| `BIO_read_ex: function(b: PBIO; var data; dlen: TIdC_SIZET; var readbytes: TIdC_SIZET): TIdC_INT; cdecl;` | <code>BIO_read_ex: function(b: PBIO; <strong>data: Pointer</strong>; dlen: TIdC_SIZET; var readbytes: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `BIO_write: function(b: PBIO; const data; dlen: TIdC_INT): TIdC_INT; cdecl;` | <code>BIO_write: function(b: PBIO; <strong>const data: Pointer</strong>; dlen: TIdC_INT): TIdC_INT; cdecl;</code> |
| `BIO_write_ex: function(b: PBIO; const data; dlen: TIdC_SIZET; var written: TIdC_SIZET): TIdC_INT; cdecl;` | <code>BIO_write_ex: function(b: PBIO; <strong>const data: Pointer</strong>; dlen: TIdC_SIZET; var written: TIdC_SIZET): TIdC_INT; cdecl;</code> |

## `TaurusTLSHeaders_evp.pas`

| Old declaration | New declaration |
| --- | --- |
| `EVP_CIPHER_meth_do_cipher = function(ctx: PEVP_CIPHER_CTX; var out_; const in_; inl: TIdC_SIZET): TIdC_INT; cdecl;` | <code>EVP_CIPHER_meth_do_cipher = function(ctx: PEVP_CIPHER_CTX; <strong>out_: PByte</strong>; <strong>const in_: PByte</strong>; inl: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `EVP_CipherFinal: function(ctx: PEVP_CIPHER_CTX; var outm; var out1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_CipherFinal: function(ctx: PEVP_CIPHER_CTX; <strong>outm: PByte</strong>; var out1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_CipherFinal_ex: function(ctx: PEVP_CIPHER_CTX; var outm; var out1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_CipherFinal_ex: function(ctx: PEVP_CIPHER_CTX; <strong>outm: PByte</strong>; var out1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_CipherUpdate: function(ctx: PEVP_CIPHER_CTX; var out_; var out1: TIdC_INT; const in_; in1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_CipherUpdate: function(ctx: PEVP_CIPHER_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT; <strong>const in_: PByte</strong>; in1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_DecryptFinal: function(ctx: PEVP_CIPHER_CTX; var outm; var out1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_DecryptFinal: function(ctx: PEVP_CIPHER_CTX; <strong>outm: PByte</strong>; var out1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_DecryptFinal_ex: function(ctx: PEVP_MD_CTX; var outm; var out1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_DecryptFinal_ex: function(<strong>ctx: PEVP_CIPHER_CTX</strong>; <strong>outm: PByte</strong>; var out1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_DecryptInit: function(ctx: PEVP_CIPHER_CTX; var out_; var out1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_DecryptInit: function(ctx: PEVP_CIPHER_CTX; <strong>const cipher: PEVP_CIPHER</strong>; <strong>const key: PByte</strong>; <strong>const iv: PByte</strong>): TIdC_INT; cdecl;</code> |
| `EVP_DecryptUpdate: function(ctx: PEVP_CIPHER_CTX; var out_; var out1: TIdC_INT; const in_; in_1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_DecryptUpdate: function(ctx: PEVP_CIPHER_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT; <strong>const in_: PByte</strong>; in_1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_EncryptFinal: function(ctx: PEVP_CIPHER_CTX; var out_; var out1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_EncryptFinal: function(ctx: PEVP_CIPHER_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_EncryptFinal_ex: function(ctx: PEVP_CIPHER_CTX; var out_; var out1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_EncryptFinal_ex: function(ctx: PEVP_CIPHER_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_EncryptUpdate: function(ctx: PEVP_CIPHER_CTX; var out_; var out1: TIdC_INT; const in_; in_1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_EncryptUpdate: function(ctx: PEVP_CIPHER_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT; <strong>const in_: PByte</strong>; in_1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_OpenFinal: function(ctx: PEVP_CIPHER_CTX; var out_; var out1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_OpenFinal: function(ctx: PEVP_CIPHER_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_SealFinal: function(ctx: PEVP_CIPHER_CTX; var out_; var out1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_SealFinal: function(ctx: PEVP_CIPHER_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_DecodeFinal: function(ctx: PEVP_ENCODE_CTX; var out_; var out1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_DecodeFinal: function(ctx: PEVP_ENCODE_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_DecodeUpdate: function(ctx: PEVP_ENCODE_CTX; var out_; var out1: TIdC_INT; const in_; in1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_DecodeUpdate: function(ctx: PEVP_ENCODE_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT; <strong>const in_: PByte</strong>; in1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_EncodeFinal: procedure(ctx: PEVP_ENCODE_CTX; var out_; var out1: TIdC_INT); cdecl;` | <code>EVP_EncodeFinal: procedure(ctx: PEVP_ENCODE_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT); cdecl;</code> |
| `EVP_EncodeUpdate: function(ctx: PEVP_ENCODE_CTX; var out_; var out1: TIdC_INT; const in_; in1: TIdC_INT): TIdC_INT; cdecl;` | <code>EVP_EncodeUpdate: function(ctx: PEVP_ENCODE_CTX; <strong>out_: PByte</strong>; var out1: TIdC_INT; <strong>const in_: PByte</strong>; in1: TIdC_INT): TIdC_INT; cdecl;</code> |
| `EVP_PKEY_decrypt: function(ctx: PEVP_PKEY_CTX; out_: PByte; var outlen: TIdC_SIZET; const in_; inlen: TIdC_SIZET): TIdC_INT; cdecl;` | <code>EVP_PKEY_decrypt: function(ctx: PEVP_PKEY_CTX; out_: PByte; var outlen: TIdC_SIZET; <strong>const in_: PByte</strong>; inlen: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `EVP_PKEY_encrypt: function(ctx: PEVP_PKEY_CTX; out_: PByte; var outlen: TIdC_SIZET; const in_; inlen: TIdC_SIZET): TIdC_INT; cdecl;` | <code>EVP_PKEY_encrypt: function(ctx: PEVP_PKEY_CTX; out_: PByte; var outlen: TIdC_SIZET; <strong>const in_: PByte</strong>; inlen: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `EVP_PKEY_meth_decrypt = function(ctx: PEVP_PKEY_CTX; out_: PByte; outlen: TIdC_SIZET; const in_; inlen: TIdC_SIZET): TIdC_INT; cdecl;` | <code>EVP_PKEY_meth_decrypt = function(ctx: PEVP_PKEY_CTX; out_: PByte; <strong>outlen: PIdC_SIZET</strong>; <strong>const in_: PByte</strong>; inlen: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `EVP_PKEY_meth_encrypt = function(ctx: PEVP_PKEY_CTX; out_: PByte; outlen: TIdC_SIZET; const in_: PByte): TIdC_INT; cdecl;` | <code>EVP_PKEY_meth_encrypt = function(ctx: PEVP_PKEY_CTX; out_: PByte; <strong>outlen: PIdC_SIZET</strong>; const in_: PByte; <strong>inlen: TIdC_SIZET</strong>): TIdC_INT; cdecl;</code> |
| `EVP_PKEY_set_type: function(pkey: PEVP_PKEY): TIdC_INT; cdecl;` | <code>EVP_PKEY_set_type: function(pkey: PEVP_PKEY; <strong>type_: TIdC_INT</strong>): TIdC_INT; cdecl;</code> |
| `d2i_PrivateKey: function(type_: TIdC_INT; a: PEVP_PKEY; const pp: PPByte; _length: TIdC_LONG): PEVP_PKEY; cdecl;` | <code>d2i_PrivateKey: function(type_: TIdC_INT; <strong>a: PPEVP_PKEY</strong>; const pp: PPByte; _length: TIdC_LONG): PEVP_PKEY; cdecl;</code> |
| `EVP_PKEY_meth_sign = function(ctx: PEVP_PKEY_CTX; sig: PByte; siglen: TIdC_SIZET; const tbs: PByte; tbslen: TIdC_SIZET): TIdC_INT; cdecl;` | <code>EVP_PKEY_meth_sign = function(ctx: PEVP_PKEY_CTX; sig: PByte; <strong>siglen: PIdC_SIZET</strong>; const tbs: PByte; tbslen: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `EVP_PKEY_meth_signctx = function(ctx: PEVP_PKEY_CTX; sig: Pbyte; siglen: TIdC_SIZET; mctx: PEVP_MD_CTX): TIdC_INT; cdecl;` | <code>EVP_PKEY_meth_signctx = function(ctx: PEVP_PKEY_CTX; sig: Pbyte; <strong>siglen: PIdC_SIZET</strong>; mctx: PEVP_MD_CTX): TIdC_INT; cdecl;</code> |
| `EVP_PKEY_meth_verify_recover = function(ctx: PEVP_PKEY_CTX; sig: PByte; siglen: TIdC_SIZET; const tbs: PByte; tbslen: TIdC_SIZET): TIdC_INT; cdecl;` | <code>EVP_PKEY_meth_verify_recover = function(ctx: PEVP_PKEY_CTX; sig: PByte; <strong>siglen: PIdC_SIZET</strong>; const tbs: PByte; tbslen: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `EVP_PKEY_meth_signctx_init = function(ctx: PEVP_PKEY_CTX): TIdC_INT; cdecl;` | <code>EVP_PKEY_meth_signctx_init = function(ctx: PEVP_PKEY_CTX; <strong>mctx: PEVP_MD_CTX</strong>): TIdC_INT; cdecl;</code> |
| `EVP_PKEY_meth_set_verify_recover: procedure(pmeth: PEVP_PKEY_METHOD; AEVP_PKEY_meth_verify_recover_init: EVP_PKEY_meth_verify_recover_init; AEVP_PKEY_meth_verify_recover: EVP_PKEY_meth_verify_recover_init); cdecl;` | <code>EVP_PKEY_meth_set_verify_recover: procedure(pmeth: PEVP_PKEY_METHOD; AEVP_PKEY_meth_verify_recover_init: EVP_PKEY_meth_verify_recover_init; <strong>AEVP_PKEY_meth_verify_recover: EVP_PKEY_meth_verify_recover</strong>); cdecl;</code> |
| `EVP_PKEY_meth_get_verify_recover: procedure(pmeth: PEVP_PKEY_METHOD; AEVP_PKEY_meth_verify_recover_init: PEVP_PKEY_meth_verify_recover_init; AEVP_PKEY_meth_verify_recover: PEVP_PKEY_meth_verify_recover_init); cdecl;` | <code>EVP_PKEY_meth_get_verify_recover: procedure(pmeth: PEVP_PKEY_METHOD; AEVP_PKEY_meth_verify_recover_init: PEVP_PKEY_meth_verify_recover_init; <strong>AEVP_PKEY_meth_verify_recover: PEVP_PKEY_meth_verify_recover</strong>); cdecl;</code> |
| `EVP_Q_mac: function(libctx: POSSL_LIB_CTX; const name, propq, subalg: PIdAnsiChar; const params: POSSL_PARAM; const key: Pointer; keylen: TIdC_SIZET; const data: PIdAnsiChar; datalen: TIdC_SIZET; _out: PIdAnsiChar; outsize: TIdC_SIZET; var outlen: TIdC_SIZET): PIdAnsiChar; cdecl;` | <code>EVP_Q_mac: function(libctx: POSSL_LIB_CTX; const name, propq, subalg: PIdAnsiChar; const params: POSSL_PARAM; const key: Pointer; keylen: TIdC_SIZET; <strong>const data: PByte</strong>; datalen: TIdC_SIZET; <strong>_out: PByte</strong>; outsize: TIdC_SIZET; var outlen: TIdC_SIZET): <strong>PByte</strong>; cdecl;</code> |
| `EVP_MAC_init: function(ctx: PEVP_MAC_CTX; const key: PIdAnsiChar; keylen: TIdC_SIZET; const params: POSSL_PARAM_ARRAY): TIdC_INT; cdecl;` | <code>EVP_MAC_init: function(ctx: PEVP_MAC_CTX; <strong>const key: PByte</strong>; keylen: TIdC_SIZET; const params: POSSL_PARAM_ARRAY): TIdC_INT; cdecl;</code> |
| `EVP_MAC_update: function(ctx: PEVP_MAC_CTX; const data: PIdAnsiChar; datalen: TIdC_SIZET): TIdC_INT; cdecl;` | <code>EVP_MAC_update: function(ctx: PEVP_MAC_CTX; <strong>const data: PByte</strong>; datalen: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `EVP_MAC_final: function(ctx: PEVP_MAC_CTX; _out: PIdAnsiChar; var outl: TIdC_SIZET; outsize: TIdC_SIZET): TIdC_INT; cdecl;` | <code>EVP_MAC_final: function(ctx: PEVP_MAC_CTX; <strong>_out: PByte</strong>; var outl: TIdC_SIZET; outsize: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `EVP_MAC_finalXOF: function(ctx: PEVP_MAC_CTX; _out: PIdAnsiChar; outsize: TIdC_SIZET): TIdC_INT; cdecl;` | <code>EVP_MAC_finalXOF: function(ctx: PEVP_MAC_CTX; <strong>_out: PByte</strong>; outsize: TIdC_SIZET): TIdC_INT; cdecl;</code> |

## `TaurusTLSHeaders_idea.pas`

| Old declaration | New declaration |
| --- | --- |
| `IDEA_cbc_encrypt: procedure(const in_: PByte; var out_; _length: TIdC_LONG; ks: PIDEA_KEY_SCHEDULE; iv: PByte; enc: TIdC_INT); cdecl;` | <code>IDEA_cbc_encrypt: procedure(const in_: PByte; <strong>out_: PByte</strong>; _length: TIdC_LONG; ks: PIDEA_KEY_SCHEDULE; iv: PByte; enc: TIdC_INT); cdecl;</code> |
| `IDEA_cfb64_encrypt: procedure(const in_: PByte; var out_; _length: TIdC_LONG; ks: PIDEA_KEY_SCHEDULE; iv: PByte; num: PIdC_INT; enc: TIdC_INT); cdecl;` | <code>IDEA_cfb64_encrypt: procedure(const in_: PByte; <strong>out_: PByte</strong>; _length: TIdC_LONG; ks: PIDEA_KEY_SCHEDULE; iv: PByte; num: PIdC_INT; enc: TIdC_INT); cdecl;</code> |
| `IDEA_ecb_encrypt: procedure(const in_: PByte; var out_; ks: PIDEA_KEY_SCHEDULE); cdecl;` | <code>IDEA_ecb_encrypt: procedure(const in_: PByte; <strong>out_: PByte</strong>; ks: PIDEA_KEY_SCHEDULE); cdecl;</code> |
| `IDEA_ofb64_encrypt: procedure(const in_: PByte; var out_; _length: TIdC_LONG; ks: PIDEA_KEY_SCHEDULE; iv: PByte; num: PIdC_INT); cdecl;` | <code>IDEA_ofb64_encrypt: procedure(const in_: PByte; <strong>out_: PByte</strong>; _length: TIdC_LONG; ks: PIDEA_KEY_SCHEDULE; iv: PByte; num: PIdC_INT); cdecl;</code> |

## `TaurusTLSHeaders_ssl.pas`

| Old declaration | New declaration |
| --- | --- |
| `SSL_get_finished: function(const s: PSSL; var buf; count: TIdC_SIZET): TIdC_SIZET; cdecl;` | <code>SSL_get_finished: function(const s: PSSL; <strong>buf: Pointer</strong>; count: TIdC_SIZET): TIdC_SIZET; cdecl;</code> |
| `SSL_get_peer_finished: function(const s: PSSL; var buf; count: TIdC_SIZET): TIdC_SIZET; cdecl;` | <code>SSL_get_peer_finished: function(const s: PSSL; <strong>buf: Pointer</strong>; count: TIdC_SIZET): TIdC_SIZET; cdecl;</code> |
| `SSL_peek: function(ssl: PSSL; var buf; num: TIdC_INT): TIdC_INT; cdecl;` | <code>SSL_peek: function(ssl: PSSL; <strong>buf: Pointer</strong>; num: TIdC_INT): TIdC_INT; cdecl;</code> |
| `SSL_peek_ex: function(ssl: PSSL; var buf; num: TIdC_SIZET; var readbytes: TIdC_SIZET): TIdC_INT; cdecl;` | <code>SSL_peek_ex: function(ssl: PSSL; <strong>buf: Pointer</strong>; num: TIdC_SIZET; var readbytes: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `SSL_read: function(ssl: PSSL; var buf; num: TIdC_INT): TIdC_INT; cdecl;` | <code>SSL_read: function(ssl: PSSL; <strong>buf: Pointer</strong>; num: TIdC_INT): TIdC_INT; cdecl;</code> |
| `SSL_read_early_data: function(s: PSSL; var buf; num: TIdC_SIZET; var readbytes: TIdC_SIZET): TIdC_INT; cdecl;` | <code>SSL_read_early_data: function(s: PSSL; <strong>buf: Pointer</strong>; num: TIdC_SIZET; var readbytes: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `SSL_read_ex: function(ssl: PSSL; var buf; num: TIdC_SIZET; var readbytes: TIdC_SIZET): TIdC_INT; cdecl;` | <code>SSL_read_ex: function(ssl: PSSL; <strong>buf: Pointer</strong>; num: TIdC_SIZET; var readbytes: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `SSL_trace: procedure(write_p: TIdC_INT; version: TIdC_INT; content_type: TIdC_INT; const buf; len: TIdC_SIZET; ssl: PSSL; arg: Pointer); cdecl;` | <code>SSL_trace: procedure(write_p: TIdC_INT; version: TIdC_INT; content_type: TIdC_INT; <strong>const buf: Pointer</strong>; len: TIdC_SIZET; ssl: PSSL; arg: Pointer); cdecl;</code> |
| `SSL_write: function(ssl: PSSL; const buf; num: TIdC_INT): TIdC_INT; cdecl;` | <code>SSL_write: function(ssl: PSSL; <strong>const buf: Pointer</strong>; num: TIdC_INT): TIdC_INT; cdecl;</code> |
| `SSL_write_early_data: function(s: PSSL; const buf; num: TIdC_SIZET; var written: TIdC_SIZET): TIdC_INT; cdecl;` | <code>SSL_write_early_data: function(s: PSSL; <strong>const buf: Pointer</strong>; num: TIdC_SIZET; var written: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `SSL_write_ex: function(s: PSSL; const buf; num: TIdC_SIZET; var written: TIdC_SIZET): TIdC_INT; cdecl;` | <code>SSL_write_ex: function(s: PSSL; <strong>const buf: Pointer</strong>; num: TIdC_SIZET; var written: TIdC_SIZET): TIdC_INT; cdecl;</code> |
| `SSL_write_ex2: function(s: PSSL; const buf; num: TIdC_SIZET; flags: TIdC_UINT64; var written: TIdC_SIZET): TIdC_INT; cdecl;` | <code>SSL_write_ex2: function(s: PSSL; <strong>const buf: Pointer</strong>; num: TIdC_SIZET; flags: TIdC_UINT64; var written: TIdC_SIZET): TIdC_INT; cdecl;</code> |
