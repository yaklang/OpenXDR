package hostimport

import (
	"encoding/base64"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestDocumentBoundaries(t *testing.T) {
	t.Run("strips_only_leading_text_bom", func(t *testing.T) {
		const body = "主机\t地址\n备注\ufeff保留\n"
		doc, err := PrepareDocument(t.Context(), "hosts.tsv", []byte("\ufeff"+body))
		if err != nil || doc.Text != body {
			t.Fatalf("导入文本 %q，错误 %v", doc.Text, err)
		}
	})
	t.Run("rejects_nul_in_utf8_text", func(t *testing.T) {
		if _, err := PrepareDocument(t.Context(), "hosts.csv", []byte("主机,地址\x00备注")); err == nil {
			t.Fatal("接受了含 NUL 的文本")
		}
	})
	t.Run("word_preserves_headers_and_footers", func(t *testing.T) {
		data := zippedDocument(t, map[string]string{
			"word/document.xml": "<p><t>主机</t><tab/><t>地址</t></p>",
			"word/header1.xml":  "<p><t>组名</t></p>",
			"word/footer1.xml":  "<p><t>联系人</t></p>",
		})
		doc, err := PrepareDocument(t.Context(), "hosts.DOCX", data)
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range []string{"主机\t地址", "word/header1.xml\n组名", "word/footer1.xml\n联系人"} {
			if !strings.Contains(doc.Text, part) {
				t.Errorf("导入的 Word 内容缺少 %q: %q", part, doc.Text)
			}
		}
	})
	t.Run("xlsx_inline_runs_keep_cell_address", func(t *testing.T) {
		data := zippedDocument(t, map[string]string{"xl/worksheets/sheet3.xml": `<worksheet><sheetData><row><c r="C4" t="inlineStr"><is><r><t>业务</t></r><r><t>主机</t></r></is></c></row></sheetData></worksheet>`})
		doc, err := PrepareDocument(t.Context(), "hosts.xlsx", data)
		if err != nil || !strings.Contains(doc.Text, "C4: 业务主机") {
			t.Fatalf("富文本单元格 %q，错误 %v", doc.Text, err)
		}
	})
	t.Run("xlsx_rejects_dangling_shared_string", func(t *testing.T) {
		data := zippedDocument(t, map[string]string{
			"xl/sharedStrings.xml":     "<sst><si><t>主机</t></si></sst>",
			"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row></sheetData></worksheet>`,
		})
		doc, err := PrepareDocument(t.Context(), "hosts.xlsx", data)
		if err == nil || doc.Text != "" {
			t.Fatalf("悬空引用应使整份工作簿导入失败: %q，错误 %v", doc.Text, err)
		}
	})
	png, err := os.ReadFile("testdata/handoff.png")
	if err != nil {
		t.Fatal(err)
	}
	pngURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	t.Run("word_orders_embedded_images_by_name", func(t *testing.T) {
		data := zippedDocument(t, map[string]string{
			"word/document.xml": "<document/>", "word/media/b.png": string(png), "word/media/a.png": string(png),
		})
		doc, err := PrepareDocument(t.Context(), "hosts.docx", data)
		want := []DocumentImage{{"word/media/a.png", pngURL}, {"word/media/b.png", pngURL}}
		if err != nil || !slices.Equal(doc.Images, want) {
			t.Fatalf("图片顺序或原文有误，共 %d 张，错误 %v", len(doc.Images), err)
		}
	})
	t.Run("word_rejects_unsupported_embedded_media", func(t *testing.T) {
		data := zippedDocument(t, map[string]string{"word/document.xml": "<p><t>主机</t></p>", "word/media/a.png": string(png), "word/media/b.png": "plain text"})
		doc, err := PrepareDocument(t.Context(), "hosts.docx", data)
		if err == nil || doc.Text != "" || len(doc.Images) != 0 {
			t.Fatalf("损坏的内嵌图片应使整份文档导入失败，错误 %v", err)
		}
	})
	t.Run("image_mime_must_match_bytes", func(t *testing.T) {
		doc := Document{Images: []DocumentImage{{"scan.jpg", strings.Replace(pngURL, "image/png", "image/jpeg", 1)}}}
		if doc.Validate() == nil {
			t.Fatal("接受了 MIME 与图片内容不符的文档")
		}
	})
	t.Run("image_payload_requires_valid_base64", func(t *testing.T) {
		doc := Document{Text: "主机", Images: []DocumentImage{{"scan.png", "data:image/png;base64,!"}}}
		if doc.Validate() == nil {
			t.Fatal("接受了含损坏 Base64 图片的文档")
		}
	})
	t.Run("image_page_limit_is_inclusive", func(t *testing.T) {
		doc := Document{Images: slices.Repeat([]DocumentImage{{"scan.png", pngURL}}, MaxPages)}
		if err := doc.Validate(); err != nil {
			t.Fatal(err)
		}
		doc.Images = append(doc.Images, doc.Images[0])
		if doc.Validate() == nil {
			t.Fatal("接受了超过页数上限的文档")
		}
	})
}
