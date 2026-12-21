#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the pdf content type.
"""

from io import StringIO
import typing as t
from pathlib import Path

from threatexchange.content_type.content_base import ContentType, FileBackedContent
from threatexchange.content_type.text import TextContent

from pdfminer.converter import TextConverter
from pdfminer.layout import LAParams
from pdfminer.pdfdocument import PDFDocument
from pdfminer.pdfinterp import PDFResourceManager, PDFPageInterpreter
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfparser import PDFParser

# The header should be the first thing in the file, but PDF readers (pdfminer
# included) accept files with some junk before it. 1024 bytes is Acrobat's limit.
_HEADER = b"%PDF-"
_HEADER_SEARCH_BYTES = 1024


class PDFContent(FileBackedContent):
    """
    Content that is in Portable Document Format.

    An instance is backed by a file with a PDF header. The rest of the file
    isn't parsed, so it can still be damaged or encrypted.
    """

    @classmethod
    def fromPath(cls, path: Path) -> t.Self:
        content = cls(path)
        with path.open("rb") as f:
            if _HEADER not in f.read(_HEADER_SEARCH_BYTES):
                raise ValueError(f"{path} is not a PDF")
        return content

    @classmethod
    def extract_additional_content(
        cls, content_arg: str
    ) -> t.List[t.Tuple[t.Type[ContentType], str]]:
        path = Path(content_arg)
        if not path.is_file():
            raise Exception(f"Not a file: {content_arg}")
        if path.suffix != ".pdf":
            raise Exception(f"Not a .pdf: {content_arg}")

        text = StringIO()
        with path.open("rb") as in_file:
            parser = PDFParser(in_file)
            doc = PDFDocument(parser)
            rsrcmgr = PDFResourceManager()
            device = TextConverter(rsrcmgr, text, laparams=LAParams())
            interpreter = PDFPageInterpreter(rsrcmgr, device)
            for page in PDFPage.create_pages(doc):
                interpreter.process_page(page)
        return [
            (TextContent, text.getvalue()),
        ]
