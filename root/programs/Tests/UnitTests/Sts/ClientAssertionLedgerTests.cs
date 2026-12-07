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
//* クラス名        ：ClientAssertionLedgerTests
//* クラス日本語名  ：使ったクライアント認証の JWT の台帳（ClientAssertionProvider.CreateId・KeepUntil）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/07  玄人 幸道         新規作成（#472）
//**********************************************************************************

using System;

using MultiPurposeAuthSite.TokenProviders;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `ClientAssertionProvider.CreateId`・`KeepUntil`（E2E は、同じ JWT の 2 回目を断ることを測る。
    /// ここでは、指紋が組ごとに分かれることと、持つ期限の決め方を測る）
    /// </summary>
    public class ClientAssertionLedgerTests
    {
        /// <summary>指紋は iss と jti の組ごとに分かれ、区切りの文字を含む値でも別の組と同じにならない</summary>
        [Fact]
        [Basis("設計：ClientAssertionProvider の XML コメント（iss と jti の組を指紋にする。クライアントが互いを塞げない） / #472")]
        public void 指紋はissとjtiの組ごとに分かれる()
        {
            string id = ClientAssertionProvider.CreateId("client-a", "jti-1");

            Assert.Equal(43, id.Length);
            Assert.Equal(id, ClientAssertionProvider.CreateId("client-a", "jti-1"));

            //  **同じ jti でも、クライアントが違えば別**（ほかのクライアントの jti を塞げない）。
            Assert.NotEqual(id, ClientAssertionProvider.CreateId("client-b", "jti-1"));
            Assert.NotEqual(id, ClientAssertionProvider.CreateId("client-a", "jti-2"));

            //  **区切りをずらしても、同じにならない**。
            Assert.NotEqual(
                ClientAssertionProvider.CreateId("a\nb", "c"),
                ClientAssertionProvider.CreateId("a", "b\nc"));
        }

        /// <summary>iss か jti が空なら、指紋を作らない（呼び出し側が断る）</summary>
        [Fact]
        [Basis("OIDC Core 1.0 §9（jti は REQUIRED） / #472")]
        public void 空の値では指紋を作らない()
        {
            Assert.Equal("", ClientAssertionProvider.CreateId("client-a", null));
            Assert.Equal("", ClientAssertionProvider.CreateId("client-a", ""));
            Assert.Equal("", ClientAssertionProvider.CreateId(null, "jti-1"));
        }

        /// <summary>記録は JWT の exp の 60 秒後まで持つ（小数は切り上げ、表せない遠い未来は最後の時刻）</summary>
        [Fact]
        [Basis("設計：ClientAssertionProvider.KeepUntil の XML コメント（exp と同じ秒も検証は通すので、exp より後まで持つ。短くはしない） / #472")]
        public void 記録はexpの後まで持つ()
        {
            Assert.Equal(60, ClientAssertionProvider.KeepMarginSeconds);

            Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1800000060).LocalDateTime,
                ClientAssertionProvider.KeepUntil(1800000000));

            //  **小数は切り上げる**（短くはしない）。
            Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1800000061).LocalDateTime,
                ClientAssertionProvider.KeepUntil(1800000000.2));

            //  **表せない遠い未来でも、例外にしない**。
            Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(253402128000).LocalDateTime,
                ClientAssertionProvider.KeepUntil(1e300));
        }
    }
}