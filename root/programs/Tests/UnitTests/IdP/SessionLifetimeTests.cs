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
//* クラス名        ：SessionLifetimeTests
//* クラス日本語名  ：SessionLifetime の単体テスト（サインインのセッションの絶対の上限）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規作成（#568）
//*  2026/12/18  玄人 幸道         再サインインで引き継ぐ時刻を測るようにした（#568 の別モデルのレビュー）
//**********************************************************************************

using System;
using System.Collections.Generic;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// `SessionLifetime`（E2E は `-ShortLifetimes` の回だけ `RT-568.5` で測る。**ふだんの通しでは測れない分（時刻を持たないチケット・設定の読み方）は、ここで測る**）
    /// </summary>
    public class SessionLifetimeTests
    {
        /// <summary>いまの時刻（固定）</summary>
        private static readonly DateTimeOffset Now = new DateTimeOffset(2026, 12, 18, 0, 0, 0, TimeSpan.Zero);

        /// <summary>サインインした時刻から数えて、上限を過ぎたら断る（上限ちょうども断る）</summary>
        /// <param name="ageHours">サインインからの時間</param>
        /// <param name="expected">断るか</param>
        [Theory]
        [Basis("OWASP ASVS 5.0.0 7.3.2 / #568（設計：SessionLifetime の remarks）")]
        [InlineData(0.0, false)]
        [InlineData(719.0, false)]
        [InlineData(720.0, true)]
        [InlineData(1000.0, true)]
        public void サインインした時刻から数えて上限を過ぎたら断る(double ageHours, bool expected)
        {
            Dictionary<string, string> items = new Dictionary<string, string>()
            {
                { SessionLifetime.SignedInAtKey, SessionLifetime.Format(Now.AddHours(-ageHours)) }
            };

            bool written;
            Assert.Equal(expected, SessionLifetime.IsExpired(items, Now, Now, TimeSpan.FromHours(720), out written));
            Assert.False(written);
        }

        /// <summary>チケットを出し直した時刻（スライド）が新しくても、サインインした時刻から数える</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 7.3.2 / #568（設計：SessionLifetime の remarks。スライドでは延びない）")]
        public void スライドで出し直してもサインインした時刻から数える()
        {
            Dictionary<string, string> items = new Dictionary<string, string>()
            {
                { SessionLifetime.SignedInAtKey, SessionLifetime.Format(Now.AddHours(-721)) }
            };

            bool written;
            Assert.True(SessionLifetime.IsExpired(items, Now.AddMinutes(-1), Now, TimeSpan.FromHours(720), out written));
        }

        /// <summary>時刻を持たないチケットは、チケットを出した時刻から数え、その時刻を書き込む</summary>
        [Fact]
        [Basis("#568（設計：SessionLifetime の remarks。#568 の前に出したチケット）")]
        public void 時刻を持たないチケットは出した時刻から数えて書き込む()
        {
            Dictionary<string, string> fresh = new Dictionary<string, string>();
            bool written;

            Assert.False(SessionLifetime.IsExpired(fresh, Now.AddHours(-1), Now, TimeSpan.FromHours(720), out written));
            Assert.True(written);
            Assert.Equal(SessionLifetime.Format(Now.AddHours(-1)), fresh[SessionLifetime.SignedInAtKey]);

            Dictionary<string, string> old = new Dictionary<string, string>() { { SessionLifetime.SignedInAtKey, "not-a-number" } };

            Assert.True(SessionLifetime.IsExpired(old, Now.AddHours(-800), Now, TimeSpan.FromHours(720), out written));
            Assert.True(written);
        }

        /// <summary>サインインのとき：引き継ぐ時刻が在ればそれ、既に在ればそのまま、どちらも無ければいま</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 7.3.2 / #568（設計：SessionLifetime.OnSigningIn の remarks。管理画面の再サインインでは延びない）")]
        public void サインインのときに書く時刻()
        {
            string carried = SessionLifetime.Format(Now.AddHours(-100));

            //  **新しいサインイン**（資格情報を確かめた）：いま
            Dictionary<string, string> signIn = new Dictionary<string, string>();
            SessionLifetime.OnSigningIn(signIn, null, Now);
            Assert.Equal(SessionLifetime.Format(Now), signIn[SessionLifetime.SignedInAtKey]);

            //  **管理画面の再サインイン**：引き継ぐ時刻
            Dictionary<string, string> reSignIn = new Dictionary<string, string>();
            SessionLifetime.OnSigningIn(reSignIn, carried, Now);
            Assert.Equal(carried, reSignIn[SessionLifetime.SignedInAtKey]);

            //  **いまのプロパティでサインインし直す**（SecurityStamp の確かめの作り直し）：そのまま
            Dictionary<string, string> regenerate = new Dictionary<string, string>() { { SessionLifetime.SignedInAtKey, carried } };
            SessionLifetime.OnSigningIn(regenerate, null, Now);
            Assert.Equal(carried, regenerate[SessionLifetime.SignedInAtKey]);

            //  **読めない引き継ぎの値は使わない**
            Dictionary<string, string> broken = new Dictionary<string, string>();
            SessionLifetime.OnSigningIn(broken, "x", Now);
            Assert.Equal(SessionLifetime.Format(Now), broken[SessionLifetime.SignedInAtKey]);
        }

        /// <summary>管理画面の再サインインで引き継ぐ時刻：在ればその時刻、時刻を持たないチケットはチケットを出した時刻</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 7.3.2 / #568（設計：SessionLifetime.CarryOver の remarks。資格情報を確かめない再サインインで延ばさない）")]
        public void 再サインインで引き継ぐ時刻()
        {
            string signedInAt = SessionLifetime.Format(Now.AddHours(-100));

            Assert.Equal(signedInAt, SessionLifetime.CarryOver(
                new Dictionary<string, string>() { { SessionLifetime.SignedInAtKey, signedInAt } }, Now.AddMinutes(-1)));

            //  **時刻を持たない（#568 の前の）チケット**：出した時刻。「いま」にしない
            Assert.Equal(SessionLifetime.Format(Now.AddHours(-200)),
                SessionLifetime.CarryOver(new Dictionary<string, string>(), Now.AddHours(-200)));

            Assert.Equal(SessionLifetime.Format(Now.AddHours(-200)), SessionLifetime.CarryOver(
                new Dictionary<string, string>() { { SessionLifetime.SignedInAtKey, "x" } }, Now.AddHours(-200)));

            Assert.Null(SessionLifetime.CarryOver(null, null));
        }

        /// <summary>設定の読み方（無い・読めない・0 以下・大きすぎるなら 720 時間。小数を書ける）</summary>
        /// <param name="text">設定の値</param>
        /// <param name="expectedSeconds">上限（秒）</param>
        [Theory]
        [Basis("OWASP ASVS 5.0.0 7.3.2 / #568（設計：Config.AuthCookieAbsoluteExpiresFromHours の remarks。外す設定は作らない）")]
        [InlineData(null, 2592000.0)]
        [InlineData("", 2592000.0)]
        [InlineData("abc", 2592000.0)]
        [InlineData("0", 2592000.0)]
        [InlineData("-1", 2592000.0)]
        [InlineData("1000000", 2592000.0)]
        [InlineData("720", 2592000.0)]
        [InlineData("24", 86400.0)]
        [InlineData("0.01", 36.0)]
        public void 設定の読み方(string text, double expectedSeconds)
        {
            Assert.Equal(expectedSeconds, Config.ParseAuthCookieAbsoluteExpiresFromHours(text).TotalSeconds, 6);
        }
    }
}
