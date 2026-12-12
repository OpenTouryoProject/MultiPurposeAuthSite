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
//* クラス名        ：XmlDtdAttacks
//* クラス日本語名  ：XML に、DTD を使う攻撃（XXE・XML 爆弾）を足す
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/13  玄人 幸道         新規（#484。XML を受ける口に当てる、XXE・XML 爆弾の型）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Text;
using System.Xml;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// XML に、**DTD を使う攻撃**（XXE・XML 爆弾）を足す（#484。口ごとではなく、XML を受けるどの口にも当てる）。
    /// </summary>
    /// <remarks>
    /// | 型 | 足すもの | 受ける側が DTD を処理すると |
    /// |---|---|---|
    /// | `ExternalEntity` | 外部の一般実体（`SYSTEM` の URL）と、その参照 | URL を取りに行き、中身を文書に入れる（XXE） |
    /// | `ExternalDtd` | 外部の DTD（`<!DOCTYPE … SYSTEM` の URL） | URL を取りに行く |
    /// | `ParameterEntity` | 外部のパラメタ実体と、内部サブセットの中の参照 | URL を取りに行く（一般実体を禁じても通ることがある） |
    /// | `EntityExpansion` | 10 倍ずつ 9 段重ねた内部の実体と、その参照 | 10^9 個に展開する（XML 爆弾） |
    ///
    /// - **実体の参照は、ルートの直下の文字列として入れる**（属性の値には外部の実体を参照できない。XML 1.0 §3.1 の WFC: No External Entity References）
    /// - **XML の中の署名は合わなくなりうる**（参照を足すので）。**Redirect Binding はクエリを署名する**ので、足した後に署名すれば合う
    /// - 取りに行ったかは、URL をテスト自身が受けて数える（`LocalHttpProbe`）
    /// </remarks>
    public static class XmlDtdAttacks
    {
        /// <summary>型の一覧（名前と、XML と URL から攻撃を作る関数）</summary>
        public static readonly IReadOnlyList<Tuple<string, Func<string, string, string>>> All =
            new List<Tuple<string, Func<string, string, string>>>()
            {
                Tuple.Create<string, Func<string, string, string>>("外部の一般実体（XXE）", XmlDtdAttacks.ExternalEntity),
                Tuple.Create<string, Func<string, string, string>>("外部の DTD", XmlDtdAttacks.ExternalDtd),
                Tuple.Create<string, Func<string, string, string>>("外部のパラメタ実体", XmlDtdAttacks.ParameterEntity),
                Tuple.Create<string, Func<string, string, string>>("実体の展開を重ねたもの（XML 爆弾）", (xml, url) => XmlDtdAttacks.EntityExpansion(xml))
            };

        /// <summary>外部の一般実体を宣言し、ルートの直下で参照する</summary>
        /// <param name="xml">XML</param>
        /// <param name="url">実体の URL</param>
        /// <returns>攻撃する XML</returns>
        public static string ExternalEntity(string xml, string url)
        {
            string root = XmlDtdAttacks.RootName(xml);

            return XmlDtdAttacks.InsertIntoRoot(
                XmlDtdAttacks.InsertDoctype(xml, "<!DOCTYPE " + root + " [<!ENTITY e2exxe SYSTEM \"" + url + "\">]>"),
                "&e2exxe;");
        }

        /// <summary>外部の DTD を宣言する</summary>
        /// <param name="xml">XML</param>
        /// <param name="url">DTD の URL</param>
        /// <returns>攻撃する XML</returns>
        public static string ExternalDtd(string xml, string url)
        {
            return XmlDtdAttacks.InsertDoctype(xml, "<!DOCTYPE " + XmlDtdAttacks.RootName(xml) + " SYSTEM \"" + url + "\">");
        }

        /// <summary>外部のパラメタ実体を宣言し、内部サブセットの中で参照する</summary>
        /// <param name="xml">XML</param>
        /// <param name="url">実体の URL</param>
        /// <returns>攻撃する XML</returns>
        public static string ParameterEntity(string xml, string url)
        {
            return XmlDtdAttacks.InsertDoctype(xml,
                "<!DOCTYPE " + XmlDtdAttacks.RootName(xml) + " [<!ENTITY % e2epe SYSTEM \"" + url + "\"> %e2epe;]>");
        }

        /// <summary>実体を 10 倍ずつ 9 段重ね、ルートの直下で参照する（XML 爆弾）</summary>
        /// <param name="xml">XML</param>
        /// <returns>攻撃する XML</returns>
        public static string EntityExpansion(string xml)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("<!DOCTYPE ").Append(XmlDtdAttacks.RootName(xml)).Append(" [<!ENTITY e2e0 \"e2e\">");

            for (int i = 1; i <= 9; i++)
            {
                sb.Append("<!ENTITY e2e").Append(i).Append(" \"");

                for (int j = 0; j < 10; j++)
                {
                    sb.Append("&e2e").Append(i - 1).Append(';');
                }

                sb.Append("\">");
            }

            sb.Append("]>");

            return XmlDtdAttacks.InsertIntoRoot(XmlDtdAttacks.InsertDoctype(xml, sb.ToString()), "&e2e9;");
        }

        /// <summary>ルートの要素の名前（接頭辞付き）</summary>
        /// <param name="xml">XML（DTD を含まないこと）</param>
        /// <returns>名前</returns>
        private static string RootName(string xml)
        {
            XmlDocument doc = new XmlDocument() { XmlResolver = null };

            using (XmlReader reader = XmlReader.Create(new System.IO.StringReader(xml),
                new XmlReaderSettings() { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
            {
                doc.Load(reader);
            }

            return doc.DocumentElement.Name;
        }

        /// <summary>XML 宣言の後（無ければ先頭）に、文書型宣言を入れる</summary>
        /// <param name="xml">XML</param>
        /// <param name="doctype">文書型宣言</param>
        /// <returns>XML</returns>
        private static string InsertDoctype(string xml, string doctype)
        {
            if (xml.StartsWith("<?xml", StringComparison.Ordinal))
            {
                int end = xml.IndexOf("?>", StringComparison.Ordinal) + 2;
                return xml.Substring(0, end) + doctype + xml.Substring(end);
            }

            return doctype + xml;
        }

        /// <summary>ルートの開始タグの直後に、文字列を入れる</summary>
        /// <param name="xml">XML（文書型宣言を入れたもの）</param>
        /// <param name="text">入れる文字列（実体の参照）</param>
        /// <returns>XML</returns>
        private static string InsertIntoRoot(string xml, string text)
        {
            // 文書型宣言の後の、最初の開始タグの終わり（属性の値に「>」は入らない前提。SAML の要求・メタデータの属性は URL と識別子）
            int doctypeEnd = xml.IndexOf("]>", StringComparison.Ordinal);
            int start = xml.IndexOf('<', (doctypeEnd < 0) ? 0 : doctypeEnd + 2);

            while (xml[start + 1] == '?' || xml[start + 1] == '!')
            {
                start = xml.IndexOf('<', start + 1);
            }

            int tagEnd = xml.IndexOf('>', start);

            if (xml[tagEnd - 1] == '/')
            {
                throw new InvalidOperationException("ルートが空の要素です。");
            }

            return xml.Substring(0, tagEnd + 1) + text + xml.Substring(tagEnd + 1);
        }
    }
}
