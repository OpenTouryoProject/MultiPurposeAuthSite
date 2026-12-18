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
//* クラス名        ：LoopbackRedirectUriTests
//* クラス日本語名  ：ループバックの IP の redirect_uri からポートを除く（CmnEndpoints.LoopbackIpUriWithoutPort）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（#545）
//**********************************************************************************

using MultiPurposeAuthSite.TokenProviders;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `CmnEndpoints.LoopbackIpUriWithoutPort`（E2E は、ポート違い・ポート無し・[::1]・localhost・パス違いを測る。
    /// ここでは、ループバックに見せかけた URI と、ポートの字句を測る）
    /// </summary>
    public class LoopbackRedirectUriTests
    {
        /// <summary>ループバックの IP の http は、ポートを除いた形になる</summary>
        [Theory]
        [Basis("RFC 8252 §7.3 / RFC 9700 §2.1 / #545")]
        [InlineData("http://127.0.0.1:12347/cb", "http://127.0.0.1/cb")]
        [InlineData("http://127.0.0.1/cb", "http://127.0.0.1/cb")]
        [InlineData("http://127.0.0.1:1/cb?x=1", "http://127.0.0.1/cb?x=1")]
        [InlineData("http://127.0.0.1:65535", "http://127.0.0.1")]
        [InlineData("http://127.0.0.1", "http://127.0.0.1")]
        [InlineData("http://127.0.0.1:8080#f", "http://127.0.0.1#f")]
        [InlineData("http://[::1]:12349/cb", "http://[::1]/cb")]
        [InlineData("http://[::1]/cb", "http://[::1]/cb")]
        public void ループバックのIPはポートを除く(string uri, string expected)
        {
            Assert.Equal(expected, CmnEndpoints.LoopbackIpUriWithoutPort(uri));
        }

        /// <summary>ループバックの IP の http でないもの・見せかけたものは、当てない（null）</summary>
        [Theory]
        [Basis("RFC 8252 §7.3 / §8.3 / RFC 9700 §2.1 / #545")]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("http://localhost:12348/cb")]          // localhost は当てない（§8.3。#545 で決めた）
        [InlineData("https://127.0.0.1:12347/cb")]         // http だけ
        [InlineData("HTTP://127.0.0.1:12347/cb")]          // 綴りを正規化しない
        [InlineData("http://127.0.0.1.evil.example/cb")]   // ホストの続き
        [InlineData("http://127.0.0.1@evil.example/cb")]   // 利用者情報
        [InlineData("http://127.0.0.1:12347@evil.example/cb")]
        [InlineData("http://127.0.0.1:/cb")]               // 数字の無いポート
        [InlineData("http://127.0.0.1:123456/cb")]         // 6 桁のポート
        [InlineData("http://127.0.0.1:12a/cb")]
        [InlineData("http://127.0.0.10/cb")]
        [InlineData("http://[::1]evil/cb")]
        [InlineData("http://rp.e2e.example:12347/cb")]
        [InlineData("myapp:/oauthredirect")]
        public void ループバックのIPでないものは当てない(string uri)
        {
            Assert.Null(CmnEndpoints.LoopbackIpUriWithoutPort(uri));
        }
    }
}
