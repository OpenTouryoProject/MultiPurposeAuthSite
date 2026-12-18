//**********************************************************************************
//* Copyright (C) 2017 Hitachi Solutions,Ltd.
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
//* クラス名        ：PasswordHashTests
//* クラス日本語名  ：パスワードのハッシュ（CustomPasswordHasher・UserManagerCore の置き換え）の単体テスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規作成（#575）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

using MultiPurposeAuthSite;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Password;

using Touryo.Infrastructure.Public.Security;
using Touryo.Infrastructure.Public.Security.Pwd;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Password
{
    /// <summary>
    /// パスワードは、PBKDF2（Open棟梁 の `GetPasswordHashV3`。210,000 回。IsDebug の配備は 1,000 回）で保管し、
    /// 古い形（`$2$` など）は照合に通ったときに今の形へ置き換える（ASVS 5.0.0 11.4.2。#575）。
    /// **保管の中身は外から見えない**ので、mem の保管で測る（net48 の `ApplicationUserManager` の置き換えは測れない。`14_TESTING.md`）。**本番の回数（210,000 回）は、設定を本番の配備（IsDebug でない）に替えて測る**。
    /// </summary>
    public class PasswordHashTests : IDisposable
    {
        /// <summary>本番（IsDebug でない配備）の形の接頭辞（210,000 回）</summary>
        private const string ProductionPrefix = "$pbkdf2-sha512$i=210000$";

        /// <summary>IsDebug の配備（mem のストア）の形の接頭辞（部品の下限の 1,000 回。人の判断。#575）</summary>
        private const string CurrentPrefix = "$pbkdf2-sha512$i=1000$";

        /// <summary>パスワード</summary>
        private const string Password = "Pa$$w0rd-575";

        /// <summary>設定（mem）</summary>
        public PasswordHashTests()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "EnableAdministrationOfUsersAndRoles", "true" }
            });
        }

        /// <summary>設定を戻す</summary>
        public void Dispose()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
        }

        /// <summary>本番の配備の設定にする（IsDebug でない。ハッシュを作って照らすだけなので、DB には繋がない）</summary>
        private static void UseProductionConfig()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "sql" },
                { "IsDebug", "false" }
            });
        }

        /// <summary>ハッシュ</summary>
        private readonly CustomPasswordHasher<ApplicationUser> Hasher = new CustomPasswordHasher<ApplicationUser>();

        /// <summary>#575 の前の形（`$2$`。鍵付きの HMACSHA512・ストレッチ 1000）</summary>
        /// <param name="password">パスワード</param>
        /// <returns>`$2$` の形のハッシュ</returns>
        private static string V2Hash(string password)
        {
            return "$2$." + GetPasswordHashV2.GetSaltedPassword(
                password, EnumKeyedHashAlgorithm.HMACSHA512, GetPassword.Generate(10, 3), 10, 1000);
        }

        /// <summary>新しく作るハッシュは、PBKDF2-HMAC-SHA512・210,000 回の形で、照合に通る（IsDebug の配備だけ 1,000 回）</summary>
        [Fact]
        [Basis("ASVS 5.0.0 11.4.2 / OpenTouryo#830 / #575")]
        public void 新しく作るハッシュはPBKDF2()
        {
            //  **本番は 210,000 回**
            PasswordHashTests.UseProductionConfig();

            string production = this.Hasher.HashPassword(null, Password);

            Assert.StartsWith(ProductionPrefix, production);
            Assert.Equal(PasswordVerificationResult.Success, this.Hasher.VerifyHashedPassword(null, production, Password));
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, production, Password + "x"));

            //  **IsDebug の配備（mem のストア）は、部品の下限の 1,000 回**（人の判断。#575）
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });

            string hashed = this.Hasher.HashPassword(null, Password);

            Assert.StartsWith(CurrentPrefix, hashed);
            Assert.DoesNotContain(Password, hashed);

            //  **ソルトは毎回違う**
            Assert.NotEqual(hashed, this.Hasher.HashPassword(null, Password));

            Assert.Equal(PasswordVerificationResult.Success, this.Hasher.VerifyHashedPassword(null, hashed, Password));
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, hashed, Password + "x"));
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, hashed, null));
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, null, Password));
        }

        /// <summary>古い形（`$2$`・`$0$`・既定でない回数の PBKDF2）は、一致したら置き換えを求め、知らない形は通さない</summary>
        [Fact]
        [Basis("ASVS 5.0.0 11.4.2 / #575")]
        public void 古い形は照合して置き換えを求める()
        {
            string v2 = PasswordHashTests.V2Hash(Password);

            Assert.Equal(PasswordVerificationResult.SuccessRehashNeeded, this.Hasher.VerifyHashedPassword(null, v2, Password));
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, v2, Password + "x"));

            Assert.Equal(PasswordVerificationResult.SuccessRehashNeeded, this.Hasher.VerifyHashedPassword(null, "$0$." + Password, Password));
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, "$0$." + Password, "other"));

            //  **ほかの方式の PBKDF2 も、今の形に置き換える**
            string sha256 = GetPasswordHashV3.GetSaltedPassword(Password, HashAlgorithmName.SHA256, 1000, 16);
            Assert.Equal(PasswordVerificationResult.SuccessRehashNeeded, this.Hasher.VerifyHashedPassword(null, sha256, Password));

            //  **IsDebug の配備では、今（1,000 回）より多い回数を下げない**（本番の DB をデバッグで開いても弱めない）
            string fewer = GetPasswordHashV3.GetSaltedPassword(Password, GetPasswordHashV3.DefaultHashAlgorithm, 100000, 16);
            string debug = GetPasswordHashV3.GetSaltedPassword(Password, GetPasswordHashV3.DefaultHashAlgorithm, 1000, 16);
            Assert.Equal(PasswordVerificationResult.Success, this.Hasher.VerifyHashedPassword(null, fewer, Password));
            Assert.Equal(PasswordVerificationResult.Success, this.Hasher.VerifyHashedPassword(null, debug, Password));

            //  **本番では、回数の少ない PBKDF2（デバッグで作った 1,000 回を含む）を、今の回数に置き換える**
            PasswordHashTests.UseProductionConfig();
            Assert.Equal(PasswordVerificationResult.SuccessRehashNeeded, this.Hasher.VerifyHashedPassword(null, fewer, Password));
            Assert.Equal(PasswordVerificationResult.SuccessRehashNeeded, this.Hasher.VerifyHashedPassword(null, debug, Password));
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, debug, Password + "x"));
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });

            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, "$9$." + Password, Password));

            //  **形の壊れた PBKDF2 は、例外にせず通さない**（部品は読めない保管値を false にする）
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, "$pbkdf2-sha512$i=abc$x$y", Password));
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, Password, Password));
        }

        /// <summary>
        /// 古い形の照合の失敗にも、今の形の照合と同じだけ時間を掛ける
        /// （応答の速さで、置き換え前の利用者が居ることを分からせない。居ない利用者にも今の形で照合する）
        /// </summary>
        /// <remarks>**本番の回数（210,000 回）で、古い形の失敗が、今の形の失敗の 4 分の 1 より速くないこと**を測る（古い形だけなら数ミリ秒で、数十倍の差になる）。</remarks>
        [Fact]
        [Basis("#294 / #575")]
        public void 古い形の失敗にも今の形と同じだけ時間を掛ける()
        {
            PasswordHashTests.UseProductionConfig();

            string current = this.Hasher.HashPassword(null, Password);
            string v2 = PasswordHashTests.V2Hash(Password);

            //  **1 回目は JIT などを含むので、測らない**
            this.Hasher.VerifyHashedPassword(null, current, Password + "x");
            this.Hasher.VerifyHashedPassword(null, v2, Password + "x");

            System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, current, Password + "x"));
            TimeSpan currentElapsed = watch.Elapsed;

            watch.Restart();
            Assert.Equal(PasswordVerificationResult.Failed, this.Hasher.VerifyHashedPassword(null, v2, Password + "x"));
            TimeSpan legacyElapsed = watch.Elapsed;

            Assert.True(currentElapsed.Ticks / 4 <= legacyElapsed.Ticks,
                string.Format("古い形の失敗 {0} ms・今の形の失敗 {1} ms", legacyElapsed.TotalMilliseconds, currentElapsed.TotalMilliseconds));
        }

        /// <summary>
        /// 古い形の利用者は、サインインの照合（`CheckPasswordAsync`）で今の形に置き換わる。
        /// パスワードの変更日と SecurityStamp は変えない（変えると #559 の確かめで、ほかのセッションが切れる）
        /// </summary>
        [Fact]
        [Basis("#559 / #575")]
        public async Task サインインの照合で今の形に置き換える()
        {
            UserStoreCore store = new UserStoreCore();
            UserManagerCore manager = PasswordHashTests.Manager(store);
            ApplicationUser user = await PasswordHashTests.CreateLegacyUserAsync(store);

            string stamp = user.SecurityStamp;
            DateTime changed = user.PasswordChangeDate;

            //  **誤ったパスワードでは置き換えない**
            Assert.False(await manager.CheckPasswordAsync(user, Password + "x"));
            Assert.StartsWith("$2$", (await store.FindByIdAsync(user.Id, CancellationToken.None)).PasswordHash);

            Assert.True(await manager.CheckPasswordAsync(user, Password));

            ApplicationUser saved = await store.FindByIdAsync(user.Id, CancellationToken.None);
            Assert.StartsWith(CurrentPrefix, saved.PasswordHash);
            Assert.Equal(stamp, saved.SecurityStamp);
            Assert.Equal(changed, saved.PasswordChangeDate);

            //  **置き換えた後も、同じパスワードで通る**
            Assert.True(await manager.CheckPasswordAsync(saved, Password));
        }

        /// <summary>古い形の利用者も、パスワードを変えられる（照合で置き換えた後に、同じ物で新しいパスワードを書く）</summary>
        [Fact]
        [Basis("#575")]
        public async Task 古い形の利用者もパスワードを変えられる()
        {
            UserStoreCore store = new UserStoreCore();
            UserManagerCore manager = PasswordHashTests.Manager(store);
            ApplicationUser user = await PasswordHashTests.CreateLegacyUserAsync(store);

            IdentityResult result = await manager.ChangePasswordAsync(user, Password, Password + "-new");
            Assert.True(result.Succeeded);

            ApplicationUser saved = await store.FindByIdAsync(user.Id, CancellationToken.None);
            Assert.StartsWith(CurrentPrefix, saved.PasswordHash);
            Assert.True(await manager.CheckPasswordAsync(saved, Password + "-new"));
            Assert.False(await manager.CheckPasswordAsync(saved, Password));
        }

        /// <summary>ROPC の置き換え（`CmnEndpoints.ReplaceUserPasswordHash`）も、今の形に置き換え、SecurityStamp と変更日を変えない</summary>
        /// <remarks>**private なので、反射で呼ぶ**（ROPC の口は E2E の `RT-575.2` が通すが、置き換わったかは外から見えない）。</remarks>
        [Fact]
        [Basis("#559 / #575")]
        public async Task ROPCの照合でも今の形に置き換える()
        {
            UserStoreCore store = new UserStoreCore();
            ApplicationUser user = await PasswordHashTests.CreateLegacyUserAsync(store);

            string stamp = user.SecurityStamp;
            DateTime changed = user.PasswordChangeDate;

            System.Reflection.MethodInfo replace = typeof(MultiPurposeAuthSite.TokenProviders.CmnEndpoints).GetMethod(
                "ReplaceUserPasswordHash", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            Assert.NotNull(replace);

            replace.Invoke(null, new object[] { user, Password });

            ApplicationUser saved = await store.FindByIdAsync(user.Id, CancellationToken.None);
            Assert.StartsWith(CurrentPrefix, saved.PasswordHash);
            Assert.Equal(PasswordVerificationResult.Success, this.Hasher.VerifyHashedPassword(null, saved.PasswordHash, Password));
            Assert.Equal(stamp, saved.SecurityStamp);
            Assert.Equal(changed, saved.PasswordChangeDate);
        }

        /// <summary>`$2$` のパスワードを持つ利用者を、保管に作る</summary>
        /// <param name="store">保管</param>
        /// <returns>保管から読んだ利用者</returns>
        private static async Task<ApplicationUser> CreateLegacyUserAsync(UserStoreCore store)
        {
            ApplicationUser user = ApplicationUser.CreateUser("u" + Guid.NewGuid().ToString("N"), "u@example.com", true);
            user.PasswordHash = PasswordHashTests.V2Hash(Password);
            user.SecurityStamp = Guid.NewGuid().ToString();

            Assert.True((await store.CreateAsync(user, CancellationToken.None)).Succeeded);

            return await store.FindByIdAsync(user.Id, CancellationToken.None);
        }

        /// <summary>UserManagerCore を作る（パスワードのハッシュは CustomPasswordHasher）</summary>
        /// <param name="store">保管</param>
        /// <returns>UserManagerCore</returns>
        private static UserManagerCore Manager(UserStoreCore store)
        {
            return new UserManagerCore(
                store,
                Options.Create(new IdentityOptions()),
                new CustomPasswordHasher<ApplicationUser>(),
                new IUserValidator<ApplicationUser>[0],
                new IPasswordValidator<ApplicationUser>[0],
                new UpperInvariantLookupNormalizer(),
                new IdentityErrorDescriber(),
                null,
                NullLogger<UserManager<ApplicationUser>>.Instance);
        }
    }
}
