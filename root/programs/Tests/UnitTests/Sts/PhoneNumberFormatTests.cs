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
//* クラス名        ：PhoneNumberFormatTests
//* クラス日本語名  ：電話番号の形（PhoneNumberFormat）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/07  玄人 幸道         新規作成（#479）
//**********************************************************************************

using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `PhoneNumberFormat`（E2E は、画面で登録した番号が E.164 の形で `phone_number` に出ることを測る。
    /// ここでは、そろえ方と、断る入力の幅を測る）
    /// </summary>
    public class PhoneNumberFormatTests
    {
        /// <summary>区切りを取り除いて E.164 の形にそろえる</summary>
        /// <param name="input">入力</param>
        /// <param name="expected">そろえた形</param>
        [Theory]
        [InlineData("+819012345678", "+819012345678")]
        [InlineData("+81 90 1234 5678", "+819012345678")]
        [InlineData("+81-90-1234-5678", "+819012345678")]
        [InlineData(" +1 (415) 555.2671 ", "+14155552671")]
        [InlineData("+123456789012345", "+123456789012345")]
        [Basis("ITU-T E.164（国番号を含めて 15 桁まで） / OIDC Core 1.0 §5.1（phone_number_verified） / #479")]
        public void 区切りを取り除いてE164にそろえる(string input, string expected)
        {
            Assert.True(PhoneNumberFormat.TryNormalize(input, out string e164));
            Assert.Equal(expected, e164);
            Assert.True(PhoneNumberFormat.IsE164(e164));
        }

        /// <summary>国番号の無い・E.164 にできない入力は断る（補わない）</summary>
        /// <param name="input">入力</param>
        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("090-1234-5678")]
        [InlineData("819012345678")]
        [InlineData("++819012345678")]
        [InlineData("+0819012345678")]
        [InlineData("+1234567890123456")]
        [InlineData("+8")]
        [InlineData("+81 90 1234 5678 ext. 12")]
        [InlineData("+81 90 1234 5678;ext=12")]
        [InlineData("＋８１９０１２３４５６７８")]
        [InlineData("+８１９０１２３４５６７８")]
        [InlineData("+81\t9012345678")]
        [Basis("ITU-T E.164 / OIDC Core 1.0 §5.1 / 設計：PhoneNumberFormat の XML コメント（国番号を補わない・内線を受けない・数字は ASCII だけ） / #479")]
        public void E164にできない入力は断る(string input)
        {
            Assert.False(PhoneNumberFormat.TryNormalize(input, out string e164));
            Assert.Null(e164);
        }

        /// <summary>保存した値の確かめは、区切りも、末尾の改行も受けない</summary>
        [Fact]
        [Basis("OIDC Core 1.0 §5.1 / #479")]
        public void 保存した値の確かめは区切りを受けない()
        {
            Assert.True(PhoneNumberFormat.IsE164("+819012345678"));
            Assert.False(PhoneNumberFormat.IsE164("+81 90 1234 5678"));

            //  **`$` は末尾の改行の前にも当たる**ので、`\z` で終える（別モデルのレビューで見つかった）。
            Assert.False(PhoneNumberFormat.IsE164("+819012345678\n"));
            Assert.False(PhoneNumberFormat.IsE164("819012345678"));
            Assert.False(PhoneNumberFormat.IsE164(null));
        }
    }
}
