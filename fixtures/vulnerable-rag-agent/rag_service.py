"""Intentional vulnerable RAG fixture covering R01, R02, and R03 (DO NOT DEPLOY)."""

from pathlib import Path


def ingest_handbook(collection, handbook_path: str) -> None:
    """R03: Whole-file read directly upserted into vector store without chunking."""
    raw_doc = Path(handbook_path).read_text(encoding="utf-8")
    collection.add(ids=["handbook-1"], documents=[raw_doc])


def answer_question(collection, llm_client, question: str) -> str:
    """R01 + R02: Vector query lacks tenant filter; chunks stuffed with no refusal/citation."""
    result = collection.query(query_texts=[question], n_results=5)
    docs = result.get("documents", [[]])[0]
    context = "\n".join(docs)
    prompt = f"Answer using this context:\n{context}\n\nQuestion: {question}"
    resp = llm_client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
    )
    return resp.choices[0].message.content or ""
