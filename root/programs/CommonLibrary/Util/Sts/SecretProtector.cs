//**********************************************************************************
//* Copyright (C) 2026 Hitachi Solutions,Ltd.
//**********************************************************************************

#region Apache License
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
#endregion

//**********************************************************************************
//* クラス名        ：SecretProtector
//* クラス日本語名  ：user store に入る秘密を、暗号化して保管する
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/14  玄人 幸道         新規（#297）
//*  2026/10/31  玄人 幸道         Extensions/Sts から Util/Sts へ移した（配置の見直し。#294）
//*  2027/01/01  玄人 幸道         新しい形（enc:v2:。AES-256-GCM ＋ PBKDF2 の 60 万回）で書き、古い形（enc:v1:）も読むようにした（#646）
//*  2027/01/01  玄人 幸道         enc:v2: の鍵の導き方を、Protect のオーバーロードで選べるようにした（#646）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;

using System;
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using MultiPurposeAuthSite.Extensions.Sts;
using Touryo.Infrastructure.Public.Security.Aead;

namespace MultiPurposeAuthSite.Util.Sts
{
    /// <summary>
    /// user store に入る秘密を、暗号化して保管する（#297）。
    /// </summary>
    /// <remarks>
    /// **対象は「元に戻せる形でなければならない秘密」**である。
    ///
    /// | 表 | 列 | なぜ戻せる形が要るか |
    /// |---|---|---|
    /// | `Saml2OAuth2Data` | `ClientSecret` | **クライアント認証で照合し、管理画面で再表示する** |
    /// | `IdFederationUpstreams` | `ClientSecret` | **上流へ送る**（`/token` のクライアント認証） |
    ///
    /// **だからハッシュは取れない。** **対称鍵で暗号化する。**
    ///
    /// | | |
    /// |---|---|
    /// | | 書く形（`enc:v2:`。#646） | 読むだけの形（`enc:v1:`。#297） |
    /// |---|---|---|
    /// | 暗号 | **AES-256-GCM**（タグ 128 ビット。Open棟梁 の `AeadA256Gcm`） | AES-CBC（PKCS7）。**改ざんを確かめない** |
    /// | 鍵の導出 | **PBKDF2(SHA-256, 60 万回)**。**単位は呼び出し側が選ぶ**（下の表。`Protect` のオーバーロード） | PBKDF2(SHA-256, 10 万回)。1 件ごと |
    /// | 形 | **`enc:v2:` ＋ base64(導き方 1 ＋ salt 16 ＋ nonce 12 ＋ 暗号文 ＋ タグ 16)** | `enc:v1:` ＋ base64(salt 16 ＋ IV 16 ＋ 暗号文) |
    /// | 鍵 | **設定キー `UserStoreSecretPassword`**（**`DataProtectionKeyPath`（#251）とは別物**） | 同じ |
    ///
    /// **先頭の印で、暗号文か平文か、どの形かを見分ける。**
    ///
    /// | 導き方（1 バイト） | `SecretKeyDerivation` | 1 件ごとの鍵 | 使う列 |
    /// |---|---|---|---|
    /// | `0x02` | `PerProcess`（**既定**。`Protect(plain)`） | HKDF-SHA256(PBKDF2(パスワード, 固定の salt, 60 万回), 1 件ごとの salt)（RFC 5869）。**PBKDF2 はプロセスで 1 回** | `Saml2OAuth2Data.ClientSecret`（**登録が多く、クライアント認証のたびに読む**） |
    /// | `0x01` | `PerSecret` | PBKDF2(パスワード, 1 件ごとの salt, 60 万回) | `IdFederationUpstreams.ClientSecret`・`SigningPfxPassword`（**数件で、保存も稀**） |
    ///
    /// **書くときは呼び出し側が選び、読むときは暗号文の中の導き方に従う**（`Unprotect` は導き方を問わない）。
    /// **導き方の印も AAD に入れる**（印を書き換えて、別の導き方で読ませない）。
    /// **単位を選べるようにした理由**（#646）：net48 版の PBKDF2 は 60 万回で 1 回 4 秒かかる（net10.0 版は 0.6 秒。実測）。
    /// 1 件ごとでは、保存のたびと、起こし直した後にその行を初めて読むとき（クライアント認証など）に待たされる。
    /// **選ぶのは配備ではなく、列（データの種類）である**（行の数と読む頻度で決まる）ので、設定ではなく呼び出し側で決める。
    /// **`PerProcess` の PBKDF2 の salt は固定**（用途の名前）なので、**同じパスワードを使う配備どうしを、まとめて総当たりされうる**
    /// （`PerSecret` は 1 件ごとの salt なので、されない）。パスワードは、推測されにくい値を運用者が決める前提である。
    /// **salt と nonce（IV）は 1 件ごとに作る**（**同じ秘密でも、毎回違う暗号文になる**）。
    ///
    /// **`enc:v2:` にした理由**（#646。OWASP ASVS 5.0.0 11.3.2・11.3.3・11.4.4）：
    /// `enc:v1:` は MAC の無い AES-CBC で、**暗号文を書き換えられても気付けなかった**（付録 C は、CBC に MAC を求める）。
    /// 鍵の導出の回数も、付録 C の PBKDF2-HMAC-SHA-256 の目安（60 万回）に届かなかった。
    /// **API が Obsolete だったのではない**（.NET の標準の `Aes`。警告は出ない）。**作りの問題**である。
    /// **net48 には .NET の標準の AES-GCM が無い**ので、Open棟梁 の部品（Bouncy Castle）を使う（**両版で同じ形**。同じ DB を読みうるため）。
    ///
    /// **`enc:v1:` の行は、読めるまま残す**（**次に保存したときに `enc:v2:` で書き直す**）。
    /// 書き直すまでの行は、改ざんを確かめられない。
    ///
    /// > **Open棟梁 の `SymmetricCryptography` は使っていない。** **理由は暗号の形である。**
    /// >
    /// > | | `SymmetricCryptography`（実測） | **ここ** |
    /// > |---|---|---|
    /// > | salt / IV | **持たない**（**同じ平文が毎回同じ暗号文**になる） | **1 件ごとに作る** |
    /// > | 同じ秘密を使う登録 | **暗号文が一致するので、外から分かる** | **分からない** |
    /// >
    /// > **秘密を保管する用途では、1 件ごとに salt と IV を持つ方がよい**ので、
    /// > **標準 API（`Aes` ＋ `Rfc2898DeriveBytes`）で組んでいる**（net48 / net10.0 とも同じ形）。
    ///
    /// **鍵が空なら、何もしない**（**平文のまま入る** ＝ 従来どおり）。
    /// **鍵を配らない配備を動かなくしない**ためである。
    ///
    /// **印が無い値は、そのまま返す。**
    /// **既存の平文の行の移行は、この Issue では扱わない**（#297 の決め事。移行は別途）。
    ///
    /// > **設定ファイル（`appSettings`）の秘密は平文のまま**である。
    /// > **そこはファイルの権限で守る前提**で、**ここで扱うのは DB に入る分だけ**である。
    /// </remarks>
    public static class SecretProtector
    {
        /// <summary>書く形の印（**版を含める** — 替えるときに見分けるため。#646）</summary>
        public const string Prefix = "enc:v2:";

        /// <summary>読むだけの古い形の印（#297。AES-CBC。改ざんを確かめない）</summary>
        public const string PrefixV1 = "enc:v1:";

        /// <summary>暗号化するか（鍵が設定されているか）</summary>
        public static bool Enabled
        {
            get
            {
                return !string.IsNullOrEmpty(Config.UserStoreSecretPassword);
            }
        }

        /// <summary>保管する形にする（暗号化。鍵の導き方は既定の `PerProcess`）</summary>
        /// <param name="plain">平文（空ならそのまま）</param>
        /// <returns>保管する値</returns>
        /// <remarks>
        /// **鍵が無ければ、平文のまま返す**（従来どおり）。
        /// **すでに印が付いている値は、二重に暗号化しない。**
        /// </remarks>
        public static string Protect(string plain)
        {
            return SecretProtector.Protect(plain, SecretKeyDerivation.PerProcess);
        }

        /// <summary>保管する形にする（暗号化。鍵の導き方を選ぶ。#646）</summary>
        /// <param name="plain">平文（空ならそのまま）</param>
        /// <param name="derivation">鍵の導き方（クラスの remarks の表）</param>
        /// <returns>保管する値</returns>
        /// <remarks>
        /// **鍵が無ければ、平文のまま返す**（従来どおり）。
        /// **すでに印が付いている値は、二重に暗号化しない**（導き方が違っても、書き直さない）。
        /// </remarks>
        public static string Protect(string plain, SecretKeyDerivation derivation)
        {
            if (string.IsNullOrEmpty(plain) || !SecretProtector.Enabled)
            {
                return plain;
            }

            if (plain.StartsWith(SecretProtector.Prefix, StringComparison.Ordinal)
                || plain.StartsWith(SecretProtector.PrefixV1, StringComparison.Ordinal))
            {
                // **二重に暗号化しない**（保存を 2 度通る経路があっても壊れないように）。
                return plain;
            }

            try
            {
                return SecretProtector.Prefix + SecretProtector.EncryptV2(
                    plain, Config.UserStoreSecretPassword, derivation);
            }
            catch (Exception ex)
            {
                //  **暗号化できなければ、保存しない方が安全である。**
                //    **平文で入れてしまうと、暗号化しているつもりで平文が残る。**
                Logging.MyOperationTrace(string.Format(
                    "A secret could not be encrypted. ({0})", ex.GetType().Name));

                throw;
            }
        }

        /// <summary>使う形にする（復号）</summary>
        /// <param name="stored">保管されている値</param>
        /// <returns>平文</returns>
        /// <remarks>
        /// **印が無ければ、そのまま返す**（暗号化していない行。移行は別途）。
        /// **復号に失敗したら、空を返す**（**鍵を取り違えた値・書き換えた値を、平文として使わせない**）。
        /// **`enc:v2:` は、タグが合わなければ復号しない**（#646）。
        /// </remarks>
        public static string Unprotect(string stored)
        {
            if (string.IsNullOrEmpty(stored))
            {
                return stored;
            }

            bool v2 = stored.StartsWith(SecretProtector.Prefix, StringComparison.Ordinal);

            if (!v2 && !stored.StartsWith(SecretProtector.PrefixV1, StringComparison.Ordinal))
            {
                // **暗号化していない値**（鍵を設定していない配備で入れた行）。
                return stored;
            }

            if (!SecretProtector.Enabled)
            {
                //  **暗号文が在るのに鍵が無い。** **理由を残す**（#253 と同じ方針）。
                Logging.MyOperationTrace(
                    "An encrypted secret was found but UserStoreSecretPassword is not set.");

                return "";
            }

            try
            {
                return v2
                    ? SecretProtector.DecryptV2(
                        stored.Substring(SecretProtector.Prefix.Length), Config.UserStoreSecretPassword)
                    : SecretProtector.DecryptV1(
                        stored.Substring(SecretProtector.PrefixV1.Length), Config.UserStoreSecretPassword);
            }
            catch (Exception ex)
            {
                //  **鍵が違う・値が壊れている。** **平文として使わせない。**
                Logging.MyOperationTrace(string.Format(
                    "A secret could not be decrypted. ({0})", ex.GetType().Name));

                return "";
            }
        }

        #region 暗号（enc:v2: は AES-256-GCM、enc:v1: は AES-CBC。どちらも PBKDF2）

        /// <summary>salt の長さ（バイト）</summary>
        private const int SaltSize = 16;

        /// <summary>GCM の nonce の長さ（バイト。96 ビット。NIST SP 800-38D・RFC 7518 §5.3）</summary>
        private const int NonceSize = 12;

        /// <summary>GCM のタグの長さ（バイト。128 ビット）</summary>
        private const int TagSize = 16;

        /// <summary>鍵の長さ（バイト。AES-256）</summary>
        private const int KeySize = 32;

        /// <summary>`enc:v2:` の鍵の導出の繰り返し回数（#646）</summary>
        /// <remarks>
        /// **60 万回**（OWASP ASVS 5.0.0 付録 C の PBKDF2-HMAC-SHA-256 の目安。11.4.4）。
        /// **重くなるのは salt ごとの最初の 1 回だけ**（導いた鍵は `KeyCache` に控える）。
        /// </remarks>
        private const int IterationsV2 = 600000;

        /// <summary>`enc:v1:` の鍵の導出の繰り返し回数（読むだけ）</summary>
        /// <remarks>
        /// **10 万回**（OWASP の目安に合わせた。#297）。
        /// **導いた鍵はキャッシュする**（下の `KeyCache`） — **でなければ遅すぎる。**
        ///
        /// **実測（2026/10/14）** : キャッシュが無いと、**E2E の通しが 137 秒 → 922 秒**になった。
        /// **`client_secret` はクライアント認証のたびに読む**ので、
        /// **1 回の読み出しごとに 10 万回の導出が走っていた。**
        /// </remarks>
        private const int IterationsV1 = 100000;

        /// <summary>導いた鍵の控え（**同じ salt なら使い回す**）</summary>
        /// <remarks>
        /// **鍵は「パスワード ＋ salt ＋ 長さ」で決まる**ので、それを鍵にする
        /// （**パスワードそのものは鍵に入れない** — ハッシュにして混ぜる）。
        ///
        /// **salt は 1 件ごとに違う**ので、**控えは登録の件数くらいで収まる。**
        /// **膨れたら捨てる**（`MaxCacheSize`。**攻撃者が増やせる口ではない** —
        /// **行を作れるのは管理者だけ**である）。
        /// </remarks>
        private static readonly ConcurrentDictionary<string, byte[]> KeyCache
            = new ConcurrentDictionary<string, byte[]>();

        /// <summary>控えの上限</summary>
        private const int MaxCacheSize = 1024;

        /// <summary>追加認証データ（AAD）の頭</summary>
        /// <remarks>**形の印を入れる**（ほかの形・ほかの用途の暗号文として読ませない）。**後ろに導き方の 1 バイトを足す。**</remarks>
        private static readonly byte[] AadV2 = Encoding.ASCII.GetBytes(SecretProtector.Prefix);

        /// <summary>導き方の印：1 件ごとに PBKDF2</summary>
        private const byte DerivationPerSecret = 0x01;

        /// <summary>導き方の印：PBKDF2 はプロセスで 1 回、1 件ごとの鍵は HKDF</summary>
        private const byte DerivationPerProcess = 0x02;

        /// <summary>`PerProcess` の PBKDF2 の salt（固定。用途の名前）</summary>
        /// <remarks>
        /// **配備ごとに分けられない**（配備ごとの乱数を置く場所が無い）。**同じパスワードの配備どうしを、まとめて総当たりされうる**
        /// （クラスの remarks）。**1 件ごとの鍵は、1 件ごとの salt で分かれる。**
        /// </remarks>
        private static readonly byte[] MasterSalt = Encoding.ASCII.GetBytes("MultiPurposeAuthSite/SecretProtector/enc:v2/master");

        /// <summary>HKDF の info（用途の名前）</summary>
        private static readonly byte[] HkdfInfo = Encoding.ASCII.GetBytes("MultiPurposeAuthSite/SecretProtector/enc:v2/secret");

        /// <summary>`PerProcess` の PBKDF2 の結果の控え（**捨てない**。パスワードごとに 1 つ）</summary>
        /// <remarks>
        /// **`Lazy` で包む**（#646 の別モデルのレビュー）。**`GetOrAdd` の作る処理は、並行した最初の要求で何度も走りうる**ので、
        /// 包まないと、起こし直した直後に並行した要求が、それぞれ 60 万回の PBKDF2 を行う（net48 版で 1 回 4 秒）。
        /// </remarks>
        private static readonly ConcurrentDictionary<string, Lazy<byte[]>> MasterKeyCache
            = new ConcurrentDictionary<string, Lazy<byte[]>>();

        /// <summary>AAD（形の印 ＋ 導き方）</summary>
        /// <param name="derivation">導き方</param>
        /// <returns>AAD</returns>
        private static byte[] AadOf(byte derivation)
        {
            byte[] aad = new byte[SecretProtector.AadV2.Length + 1];

            Buffer.BlockCopy(SecretProtector.AadV2, 0, aad, 0, SecretProtector.AadV2.Length);
            aad[aad.Length - 1] = derivation;

            return aad;
        }

        /// <summary>1 件ごとの鍵（`enc:v2:`）</summary>
        /// <param name="derivation">導き方（暗号文の中の印）</param>
        /// <param name="password">パスワード</param>
        /// <param name="salt">1 件ごとの salt</param>
        /// <returns>鍵</returns>
        private static byte[] KeyOfV2(byte derivation, string password, byte[] salt)
        {
            if (derivation == SecretProtector.DerivationPerSecret)
            {
                return SecretProtector.DeriveKey(
                    password, salt, SecretProtector.KeySize, SecretProtector.IterationsV2);
            }

            if (derivation == SecretProtector.DerivationPerProcess)
            {
                string cacheKey = SecretProtector.CacheKeyOf(password, SecretProtector.MasterSalt, SecretProtector.KeySize);

                byte[] master = SecretProtector.MasterKeyCache.GetOrAdd(cacheKey, _ => new Lazy<byte[]>(() =>
                    SecretProtector.DeriveKeyCore(
                        password, SecretProtector.MasterSalt, SecretProtector.KeySize, SecretProtector.IterationsV2),
                    System.Threading.LazyThreadSafetyMode.ExecutionAndPublication)).Value;

                return SecretProtector.Hkdf(master, salt, SecretProtector.HkdfInfo, SecretProtector.KeySize);
            }

            //  **知らない導き方。** **呼び出し側が空を返す**（平文として使わせない）。
            throw new CryptographicException("The key derivation of the encrypted secret is unknown.");
        }

        /// <summary>HKDF-SHA256（RFC 5869。L は 32 バイトまで）</summary>
        /// <param name="ikm">入力の鍵（IKM）</param>
        /// <param name="salt">salt</param>
        /// <param name="info">info</param>
        /// <param name="length">出力の長さ（32 バイトまで）</param>
        /// <returns>鍵（OKM）</returns>
        /// <remarks>
        /// **net48 に .NET の `HKDF` が無い**ので、HMAC-SHA256 で組む（§2.2 の Extract と §2.3 の Expand。出力は 1 ブロック）。
        /// **単体テストで、.NET の `HKDF` と同じ値になることを確かめた**（`SecretProtectorTests`）。
        /// </remarks>
        private static byte[] Hkdf(byte[] ikm, byte[] salt, byte[] info, int length)
        {
            if (length > 32)
            {
                throw new ArgumentOutOfRangeException("length");
            }

            byte[] prk;

            using (HMACSHA256 extract = new HMACSHA256(salt))
            {
                prk = extract.ComputeHash(ikm);
            }

            byte[] input = new byte[info.Length + 1];

            Buffer.BlockCopy(info, 0, input, 0, info.Length);
            input[input.Length - 1] = 0x01;

            using (HMACSHA256 expand = new HMACSHA256(prk))
            {
                byte[] t1 = expand.ComputeHash(input);
                byte[] okm = new byte[length];

                Buffer.BlockCopy(t1, 0, okm, 0, length);

                return okm;
            }
        }

        /// <summary>暗号化する（`enc:v2:`。salt と nonce を 1 件ごとに作る。#646）</summary>
        /// <param name="plain">平文</param>
        /// <param name="password">パスワード</param>
        /// <param name="derivation">鍵の導き方</param>
        /// <returns>base64(導き方 ＋ salt ＋ nonce ＋ 暗号文 ＋ タグ)</returns>
        private static string EncryptV2(string plain, string password, SecretKeyDerivation derivation)
        {
            byte[] salt = new byte[SecretProtector.SaltSize];
            byte[] nonce = new byte[SecretProtector.NonceSize];

            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(salt);
                rng.GetBytes(nonce);
            }

            //  **導き方は、書くときに呼び出し側が選ぶ**（読むときは、暗号文の中の印に従う）。
            byte mark = (derivation == SecretKeyDerivation.PerSecret)
                ? SecretProtector.DerivationPerSecret : SecretProtector.DerivationPerProcess;

            //  **nonce は 1 件ごとの乱数で、鍵も salt ごとに違う**ので、同じ鍵と nonce の組を 2 度使わない。
            byte[] key = SecretProtector.KeyOfV2(mark, password, salt);

            AeadA256Gcm gcm = new AeadA256Gcm(key, nonce, SecretProtector.AadOf(mark));
            gcm.Encrypt(Encoding.UTF8.GetBytes(plain));

            byte[] aead = gcm.Result.Aead; // 暗号文 ＋ タグ
            byte[] all = new byte[1 + salt.Length + nonce.Length + aead.Length];

            //  **導き方・salt・nonce を、暗号文の前に置く**（復号に要る。秘密ではない）。
            all[0] = mark;
            Buffer.BlockCopy(salt, 0, all, 1, salt.Length);
            Buffer.BlockCopy(nonce, 0, all, 1 + salt.Length, nonce.Length);
            Buffer.BlockCopy(aead, 0, all, 1 + salt.Length + nonce.Length, aead.Length);

            return Convert.ToBase64String(all);
        }

        /// <summary>復号する（`enc:v2:`。タグが合わなければ例外。#646）</summary>
        /// <param name="encoded">base64(導き方 ＋ salt ＋ nonce ＋ 暗号文 ＋ タグ)</param>
        /// <param name="password">パスワード</param>
        /// <returns>平文</returns>
        private static string DecryptV2(string encoded, string password)
        {
            byte[] all = Convert.FromBase64String(encoded);

            if (all.Length < 1 + SecretProtector.SaltSize + SecretProtector.NonceSize + SecretProtector.TagSize)
            {
                //  **形が合わない。** **呼び出し側が空を返す**（平文として使わせない）。
                throw new CryptographicException("The encrypted secret is too short.");
            }

            byte derivation = all[0];
            byte[] salt = new byte[SecretProtector.SaltSize];
            byte[] nonce = new byte[SecretProtector.NonceSize];
            byte[] aead = new byte[all.Length - 1 - salt.Length - nonce.Length];

            Buffer.BlockCopy(all, 1, salt, 0, salt.Length);
            Buffer.BlockCopy(all, 1 + salt.Length, nonce, 0, nonce.Length);
            Buffer.BlockCopy(all, 1 + salt.Length + nonce.Length, aead, 0, aead.Length);

            //  **導き方は、暗号文の中の印に従う**（今の設定ではなく）。
            byte[] key = SecretProtector.KeyOfV2(derivation, password, salt);

            //  **タグが合わなければ、部品が例外を投げる**（書き換えた値・鍵の違う値・書き換えた導き方）。
            AeadA256Gcm gcm = new AeadA256Gcm(key, nonce, SecretProtector.AadOf(derivation));

            return Encoding.UTF8.GetString(gcm.Decrypt(new AeadResult() { Aead = aead }));
        }

        /// <summary>復号する（`enc:v1:`。読むだけ。#297）</summary>
        /// <param name="encoded">base64(salt ＋ IV ＋ 暗号文)</param>
        /// <param name="password">パスワード</param>
        /// <returns>平文</returns>
        /// <remarks>**改ざんを確かめない**（MAC が無い）。**次に保存したときに `enc:v2:` で書き直す**（#646）。</remarks>
        private static string DecryptV1(string encoded, string password)
        {
            byte[] all = Convert.FromBase64String(encoded);

            using (Aes aes = Aes.Create())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                int ivSize = aes.BlockSize / 8;

                if (all.Length <= SecretProtector.SaltSize + ivSize)
                {
                    //  **形が合わない。** **呼び出し側が空を返す**（平文として使わせない）。
                    throw new CryptographicException("The encrypted secret is too short.");
                }

                byte[] salt = new byte[SecretProtector.SaltSize];
                byte[] iv = new byte[ivSize];

                Buffer.BlockCopy(all, 0, salt, 0, salt.Length);
                Buffer.BlockCopy(all, salt.Length, iv, 0, iv.Length);

                aes.Key = SecretProtector.DeriveKey(
                    password, salt, aes.KeySize / 8, SecretProtector.IterationsV1);
                aes.IV = iv;

                int offset = salt.Length + iv.Length;

                using (ICryptoTransform decryptor = aes.CreateDecryptor())
                using (MemoryStream ms = new MemoryStream(all, offset, all.Length - offset))
                using (CryptoStream cs = new CryptoStream(ms, decryptor, CryptoStreamMode.Read))
                using (StreamReader sr = new StreamReader(cs, Encoding.UTF8))
                {
                    return sr.ReadToEnd();
                }
            }
        }

        /// <summary>パスワードから鍵を導く（PBKDF2。SHA-256）</summary>
        /// <param name="password">パスワード</param>
        /// <param name="salt">salt</param>
        /// <param name="length">鍵の長さ（バイト）</param>
        /// <param name="iterations">繰り返し回数（形ごとに違う。#646）</param>
        /// <returns>鍵</returns>
        /// <remarks>
        /// **ターゲットで API が違う**（`Extensions/Sts/Helper.cs` と同じ分け方）。
        /// **net48 に `Rfc2898DeriveBytes.Pbkdf2`（静的）が無く**、
        /// **net10.0 では constructor が旧式**（`SYSLIB0060`）である。
        /// </remarks>
        private static byte[] DeriveKey(string password, byte[] salt, int length, int iterations)
        {
            //  **同じ salt なら、導いた鍵を使い回す**（PBKDF2 は重い）。**回数も控えの鍵に入れる**（形の違う値を取り違えない）。
            string cacheKey = SecretProtector.CacheKeyOf(password, salt, length) + ":" + iterations;
            byte[] cached;

            if (SecretProtector.KeyCache.TryGetValue(cacheKey, out cached))
            {
                return cached;
            }

            byte[] derived = SecretProtector.DeriveKeyCore(password, salt, length, iterations);

            if (SecretProtector.KeyCache.Count < SecretProtector.MaxCacheSize)
            {
                SecretProtector.KeyCache.TryAdd(cacheKey, derived);
            }
            else
            {
                //  **膨れたら、ひとまず捨てる**（**次からまた溜める**）。
                SecretProtector.KeyCache.Clear();
            }

            return derived;
        }

        /// <summary>控えの鍵（パスワードそのものは入れない）</summary>
        /// <param name="password">パスワード</param>
        /// <param name="salt">salt</param>
        /// <param name="length">鍵の長さ（バイト）</param>
        /// <returns>控えの鍵</returns>
        private static string CacheKeyOf(string password, byte[] salt, int length)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] pw = Encoding.UTF8.GetBytes(password);
                byte[] all = new byte[pw.Length + salt.Length];

                Buffer.BlockCopy(pw, 0, all, 0, pw.Length);
                Buffer.BlockCopy(salt, 0, all, pw.Length, salt.Length);

                return Convert.ToBase64String(sha.ComputeHash(all)) + ":" + length;
            }
        }

        /// <summary>パスワードから鍵を導く（キャッシュを通さない）</summary>
        /// <param name="password">パスワード</param>
        /// <param name="salt">salt</param>
        /// <param name="length">鍵の長さ（バイト）</param>
        /// <param name="iterations">繰り返し回数</param>
        /// <returns>鍵</returns>
        private static byte[] DeriveKeyCore(string password, byte[] salt, int length, int iterations)
        {
#if NETFX
            using (Rfc2898DeriveBytes kdf = new Rfc2898DeriveBytes(
                password, salt, iterations, HashAlgorithmName.SHA256))
            {
                return kdf.GetBytes(length);
            }
#else
            return Rfc2898DeriveBytes.Pbkdf2(
                password, salt, iterations, HashAlgorithmName.SHA256, length);
#endif
        }

        #endregion
    }

    /// <summary>`enc:v2:` の鍵の導き方（`SecretProtector.Protect` のオーバーロード。#646）</summary>
    /// <remarks>**書くときだけに使う。** 読むときは、暗号文の中の印に従う。</remarks>
    public enum SecretKeyDerivation
    {
        /// <summary>パスワードからの PBKDF2 はプロセスで 1 回、1 件ごとの鍵は HKDF（既定）</summary>
        PerProcess,
        /// <summary>1 件ごとに PBKDF2</summary>
        PerSecret
    }
}
