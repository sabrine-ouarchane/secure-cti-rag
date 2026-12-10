"""Découpage des documents en passages (chunks) avec chevauchement, en respectant les paragraphes."""
from __future__ import annotations

from dataclasses import dataclass

from .ingestion import Document


@dataclass
class Chunk:
    chunk_id: str
    text: str
    metadata: dict


def chunk_document(doc: Document, chunk_size: int = 900, overlap: int = 150) -> list[Chunk]:
    paragraphs = [p.strip() for p in doc.text.split("\n") if p.strip()]
    pieces: list[str] = []
    buf = ""
    for para in paragraphs:
        while len(para) > chunk_size:              # paragraphe trop long : découpe dure
            pieces.append((buf + "\n" + para[:chunk_size]).strip() if buf else para[:chunk_size])
            buf = ""
            para = para[chunk_size - overlap:]
        if len(buf) + len(para) + 1 > chunk_size and buf:
            pieces.append(buf)
            buf = buf[-overlap:] + "\n" + para
        else:
            buf = f"{buf}\n{para}" if buf else para
    if buf:
        pieces.append(buf)

    header = doc.title  # le titre est répété pour que chaque passage reste autoportant
    chunks = []
    for i, piece in enumerate(pieces):
        text = piece if piece.startswith(header) else f"{header}\n{piece}"
        md = doc.metadata() | {"chunk_index": i}
        chunks.append(Chunk(chunk_id=f"{doc.doc_id}::{i}", text=text, metadata=md))
    return chunks


def chunk_documents(docs: list[Document], chunk_size: int = 900, overlap: int = 150) -> list[Chunk]:
    return [c for d in docs for c in chunk_document(d, chunk_size, overlap)]
