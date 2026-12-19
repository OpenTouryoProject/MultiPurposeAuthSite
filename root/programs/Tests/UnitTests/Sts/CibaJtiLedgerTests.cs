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
//* クラス名        ：CibaJtiLedgerTests
//* クラス日本語名  ：使った CIBA の署名した要求の記録を持つ期限（CmnCibaEndpoint.TryGetJtiKeepUntil）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規作成（#587）
//**********************************************************************************

using System;

using MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.Util.Sts;

using Newtonsoft.Json.Linq;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `CmnCibaEndpoint.TryGetJtiKeepUntil`（E2E は、同時に送った同じ要求とほかのクライアントの同じ `jti` を測る（`RT-587.*`）。
    /// **記録を持つ長さは、E2E では測れない**（以前の期限 300 秒を待つことになる）ので、ここで測る）
    /// </summary>
    public class CibaJtiLedgerTests
    {
        /// <summary>記録は、要求の exp の 60 秒後まで持つ（Request Object のストアの期限ではない）</summary>
        [Fact]
        [Basis("CIBA Core 1.0 §7.1.1（jti は署名した認証要求の一意な識別子） / FAPI-CIBA ID1 §5.2.2 の 9（要求の寿命は 60 分まで） / #587")]
        public void 記録は要求のexpの後まで持つ()
        {
            //  **60 分先の exp**（#388 の上限）。**以前は、Request Object のストアの期限（既定 300 秒）で記録が消えていた。**
            long exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 3600;

            Assert.True(CmnCibaEndpoint.TryGetJtiKeepUntil(new JObject { ["exp"] = exp }, out DateTime keepUntil));
            Assert.Equal(UsedOnceProvider.KeepUntil(exp), keepUntil);
            Assert.True(DateTime.Now.AddMinutes(60) < keepUntil);

            //  **文字列の数字の exp も読む**（確かめの側と同じ読み方）。
            Assert.True(CmnCibaEndpoint.TryGetJtiKeepUntil(new JObject { ["exp"] = exp.ToString() }, out DateTime fromString));
            Assert.Equal(keepUntil, fromString);
        }

        /// <summary>exp を読めなければ、期限を決めない（呼び出し側は記録せずに断る）</summary>
        [Fact]
        [Basis("設計：CmnCibaEndpoint.ConsumeCibaJti の XML コメント（記録できなければ通さない） / #587")]
        public void expを読めなければ期限を決めない()
        {
            Assert.False(CmnCibaEndpoint.TryGetJtiKeepUntil(new JObject(), out _));
            Assert.False(CmnCibaEndpoint.TryGetJtiKeepUntil(new JObject { ["exp"] = new JObject() }, out _));
            Assert.False(CmnCibaEndpoint.TryGetJtiKeepUntil(null, out _));
        }
    }
}
