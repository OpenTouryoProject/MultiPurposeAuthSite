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
//* クラス名        ：AuthorizationCodeExpiryTests
//* クラス日本語名  ：認可コードの寿命の決め方（AuthorizationCodeProvider.LifetimeFor・IsPastOwnLifetime）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/07  玄人 幸道         新規作成（#471）
//**********************************************************************************

using System;

using MultiPurposeAuthSite.TokenProviders;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `AuthorizationCodeProvider.LifetimeFor`・`IsPastOwnLifetime`（E2E は、fapi2 の登録のコードが 60 秒で切れ、
    /// normal の登録のコードは切れないことを測る。ここでは、境目と、当てない経路・読めない値を測る）
    /// </summary>
    /// <remarks>
    /// **クラス名に `LifetimeTests` を含めない**（E2E の既定の通しが、その名前を外す。`test.ps1`）。
    /// </remarks>
    public class AuthorizationCodeExpiryTests
    {
        /// <summary>設定の既定（600 秒）</summary>
        private static readonly TimeSpan Configured = TimeSpan.FromSeconds(600);

        /// <summary>fapi2 の登録に認可エンドポイントで出すコードは、60 秒以下</summary>
        [Fact]
        [Basis("FAPI 2.0 Security Profile §5.3.2.1 / #471")]
        public void fapi2の認可エンドポイントのコードは60秒以下()
        {
            Assert.Equal(TimeSpan.FromSeconds(60),
                AuthorizationCodeProvider.LifetimeFor(AuthorizationCodeExpiryTests.Configured, "fapi2", true));

            //  **設定が 60 秒より短ければ、設定の値**（長くはしない）。
            Assert.Equal(TimeSpan.FromSeconds(30),
                AuthorizationCodeProvider.LifetimeFor(TimeSpan.FromSeconds(30), "fapi2", true));
        }

        /// <summary>fapi2 でない登録と、認可エンドポイントでない経路（CIBA・デバイスの認可）は、設定の値のまま</summary>
        [Fact]
        [Basis("設計：AuthorizationCodeProvider.LifetimeFor の XML コメント（CIBA・デバイスの認可は当てない） / #471")]
        public void ほかの登録と経路は設定の値のまま()
        {
            Assert.Equal(AuthorizationCodeExpiryTests.Configured,
                AuthorizationCodeProvider.LifetimeFor(AuthorizationCodeExpiryTests.Configured, "normal", true));
            Assert.Equal(AuthorizationCodeExpiryTests.Configured,
                AuthorizationCodeProvider.LifetimeFor(AuthorizationCodeExpiryTests.Configured, "fapi1", true));
            Assert.Equal(AuthorizationCodeExpiryTests.Configured,
                AuthorizationCodeProvider.LifetimeFor(AuthorizationCodeExpiryTests.Configured, "fapi2", false));
            Assert.Equal(AuthorizationCodeExpiryTests.Configured,
                AuthorizationCodeProvider.LifetimeFor(AuthorizationCodeExpiryTests.Configured, null, true));
        }

        /// <summary>上限を当てる（期限をコードの中身に書く）のは、fapi2 の認可エンドポイントのコードだけ（設定の値によらない）</summary>
        [Fact]
        [Basis("設計：AuthorizationCodeProvider.Create のコメント（SQL Server の作成時刻は分の精度なので、設定が 60 秒以下でも中身に書く） / #471")]
        public void 上限を当てるのはfapi2の認可エンドポイントのコードだけ()
        {
            Assert.True(AuthorizationCodeProvider.IsCapped("fapi2", true));
            Assert.False(AuthorizationCodeProvider.IsCapped("fapi2", false));
            Assert.False(AuthorizationCodeProvider.IsCapped("fapi1", true));
            Assert.False(AuthorizationCodeProvider.IsCapped("normal", true));
            Assert.False(AuthorizationCodeProvider.IsCapped(null, true));
        }

        /// <summary>中身の期限の境目（期限の秒になったら切れる）</summary>
        [Fact]
        [Basis("FAPI 2.0 Security Profile §5.3.2.1 / #471")]
        public void 中身の期限を過ぎたら切れる()
        {
            DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(1800000000);
            string value = "{\"code_exp\":\"1800000060\"}";

            Assert.False(AuthorizationCodeProvider.IsPastOwnLifetime(value, now));
            Assert.False(AuthorizationCodeProvider.IsPastOwnLifetime(value, now.AddSeconds(59)));
            Assert.True(AuthorizationCodeProvider.IsPastOwnLifetime(value, now.AddSeconds(60)));
            Assert.True(AuthorizationCodeProvider.IsPastOwnLifetime(value, now.AddSeconds(61)));
        }

        /// <summary>期限を持たない・読めない値は、中身では切らない（作成時刻の判定に任せる。例外にしない）</summary>
        [Fact]
        [Basis("設計：AuthorizationCodeProvider.IsPastOwnLifetime の XML コメント（期限を持たないコードは作成時刻だけで測る） / #471")]
        public void 期限を持たないコードは中身では切らない()
        {
            DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(1800000000);

            Assert.False(AuthorizationCodeProvider.IsPastOwnLifetime(null, now));
            Assert.False(AuthorizationCodeProvider.IsPastOwnLifetime("", now));
            Assert.False(AuthorizationCodeProvider.IsPastOwnLifetime("{\"redirect_uri\":null}", now));
            Assert.False(AuthorizationCodeProvider.IsPastOwnLifetime("{\"code_exp\":\"abc\"}", now));
            Assert.False(AuthorizationCodeProvider.IsPastOwnLifetime("{\"code_exp\":[1]}", now));
            Assert.False(AuthorizationCodeProvider.IsPastOwnLifetime("not json", now));
        }
    }
}