try:
    __import__('pysqlite3')
    import sys
    sys.modules['sqlite3'] = sys.modules.pop('pysqlite3')
except ImportError:
    pass

import os
import math
import hashlib
import chromadb
import requests
import time
import threading
import collections
from . import config
from . import utils

# 510: Above this cosine distance a chunk is unrelated to the query and does
# not belong in the context. 0 = identical, 1 = orthogonal, 2 = opposite. The
# value 0.6 is deliberately lenient — better to let a borderline chunk through
# than drop a useful one; the point is to filter obvious nonsense, not tune relevance.
RAG_MAX_DISTANCE = float(getattr(config, 'RAG_MAX_DISTANCE', 0.6) or 0.6)


def filter_by_distance(result, max_distance):
    """Extracts only sufficiently close documents from a ChromaDB response.

    Returns (documents, distances). `distances` is None when the response is
    empty or contains no distances — the caller then has nothing to filter
    and must behave as before (otherwise a silent change of the response format
    would mean RAG stops returning anything).
    """
    if not result:
        return [], None
    docs_all = (result.get('documents') or [[]])[0] or []
    dists_all = (result.get('distances') or [None])[0]
    if not docs_all:
        return [], None
    if not dists_all or len(dists_all) != len(docs_all):
        return list(docs_all), None          # no distances, no filtering
    keep = [d for d, dist in zip(docs_all, dists_all) if dist is not None
            and dist <= max_distance]
    return keep, list(dists_all)


class RAGEngine:
    def __init__(self):
        self.collection_name = "sentinel_kb"
        self.is_ready = False
        self.db_lock = threading.Lock()

        db_path = getattr(config, "CHROMADB_PATH", "")
        if db_path and not os.path.exists(db_path):
            os.makedirs(db_path, exist_ok=True)

        utils.log_message(f"RAG: Initializing Vector DB at {db_path}")
        self.client = None
        self.collection = None
        self.kb_chunks = []
        self._idf = {}
        self.kb_file = getattr(config, "KB_FILE_PATH", "")
        self.last_load_time = 0
        self.stats = {
            "model_name": "nomic-embed-text",
            "total_embeddings": 0,
            "last_latency": 0.0,
            "latencies": collections.deque(maxlen=50)
        }

        self._load_text_chunks()
        
        try:
            if db_path:
                self.client = chromadb.PersistentClient(path=db_path)
                self.collection = self.client.get_or_create_collection(
                    name=self.collection_name,
                    metadata={"hnsw:space": "cosine"} 
                )
        except Exception as e:
            utils.log_message(f"RAG Critical Init Error: {e}")
            self.client = None

    def initialize_background(self):
        t = threading.Thread(target=self._ingest_worker, daemon=True, name="RAG-Indexer")
        t.start()

    def _ingest_worker(self):
        try:
            self.ingest_knowledge_base()
        except Exception as e:
            utils.log_message(f"RAG Background Worker Error: {e}")

    def get_status(self):
        status_suffix = " (Ready)" if self.is_ready else " (Indexing...)"
        backend = ""
        count = 0
        if self.client and self.collection:
            try:
                count = self.collection.count()
            except: pass
            return f"Vector DB ({count} items){status_suffix}{backend}"
        return f"Text Search Only ({len(self.kb_chunks)} chunks){backend}"

    def _learned_file(self) -> str:
        """File with learned chunks (resolved issues) — survives a restart."""
        data_dir = getattr(config, 'DATA_DIR', '/var/lib/sentinel')
        return os.path.join(data_dir, 'learned_kb.txt')

    def _load_text_chunks(self):
        chunks = []
        for path in (self.kb_file, self._learned_file()):
            if not path or not os.path.exists(path):
                continue
            try:
                with open(path, 'r', encoding='utf-8', errors='replace') as f:
                    content = f.read()
                if "<<<SENTINEL_ENTRY>>>" in content:
                    raw = content.split("<<<SENTINEL_ENTRY>>>")
                    chunks.extend(c.strip() for c in raw if c.strip())
                else:
                    # 514: the main KB has no separators — split by sections, not
                    # fixed blocks. A fixed length cuts a procedure in the middle
                    # and the model gets half of the instructions.
                    from . import rag_utils
                    chunks.extend(rag_utils.split_by_structure(content))
            except Exception as e:
                utils.log_message(f"RAG chunk load error ({path}): {e}")
        if chunks:
            # 513: the same insight stored three times eats context at the expense of others
            try:
                from . import rag_utils
                before = len(chunks)
                chunks = rag_utils.dedupe_chunks(chunks)
                if before != len(chunks):
                    utils.log_message(f"RAG: {before - len(chunks)} duplicate chunks dropped")
            except Exception as e:
                utils.log_message(f"RAG dedupe failed: {e}")
            self.kb_chunks = chunks
            self._build_idf_index()

    def add_learned_chunk(self, text: str, source: str = "learned") -> bool:
        """428: Adds a learned insight to the KB — file + incremental vector index."""
        text = (text or "").strip()
        if not text:
            return False
        try:
            lf = self._learned_file()
            os.makedirs(os.path.dirname(lf), exist_ok=True)
            with open(lf, 'a', encoding='utf-8') as f:
                f.write("\n<<<SENTINEL_ENTRY>>>\n" + text + "\n")
        except Exception as e:
            utils.log_message(f"RAG learned-file write error: {e}")
        # 513: do not add what is already there — a duplicate only eats context
        if any(' '.join(text.lower().split()) == ' '.join(c.lower().split())
               for c in self.kb_chunks[-200:]):
            utils.log_message("RAG: learned chunk is a duplicate, skipped")
            return True
        self.kb_chunks.append(text)
        self._build_idf_index()
        if self.client and self.collection:
            try:
                emb = self._get_embedding(text)
                if emb:
                    cid = hashlib.md5(text.encode()).hexdigest()
                    with self.db_lock:
                        self.collection.add(ids=[cid], documents=[text],
                                            embeddings=[emb],
                                            metadatas=[{"source": source}])
            except Exception as e:
                utils.log_message(f"RAG learned-chunk index error: {e}")
        utils.log_message(f"RAG: learned new chunk ({source}, {len(text)} chars)")
        return True

    def _build_idf_index(self):
        N = len(self.kb_chunks)
        if N == 0:
            self._idf = {}
            return
        df = collections.Counter()
        for chunk in self.kb_chunks:
            df.update(set(chunk.lower().split()))
        self._idf = {term: math.log((N + 1) / (count + 1)) for term, count in df.items()}

    def _get_embedding(self, text):
        if not text or not text.strip(): return None
        if not self.client: return None

        return self._get_embedding_ollama(text)

    def _get_embedding_ollama(self, text):
        """nomic-embed-text embedding via OpenAI /v1/embeddings (typically the AI gateway).
        Address: EMBEDDING_OLLAMA_URL, otherwise the base of OLLAMA_URL."""
        start_ts = time.time()
        try:
            emb_base = (getattr(config, 'EMBEDDING_OLLAMA_URL', '') or '').rstrip('/')
            if not emb_base:
                emb_base = config.OLLAMA_URL.split('/v1/')[0].rstrip('/')
            if emb_base.endswith('/v1'):
                emb_base = emb_base[:-3]
            url = f"{emb_base}/v1/embeddings"
            payload = {"model": "nomic-embed-text", "input": text}
            headers = {"Authorization": f"Bearer {config.OLLAMA_API_KEY}"} if config.OLLAMA_API_KEY else {}

            resp = requests.post(url, json=payload, headers=headers, timeout=60)

            if resp.status_code == 404:
                utils.log_message("RAG Error: Model 'nomic-embed-text' not found. Disabling Vector DB.")
                self.client = None
                return None

            resp.raise_for_status()
            latency = time.time() - start_ts
            self.stats["total_embeddings"] += 1
            self.stats["last_latency"] = latency
            self.stats["latencies"].append(latency)
            data = resp.json()
            # OpenAI format: {"data": [{"embedding": [...]}]}
            # Ollama format: {"embedding": [...]}
            if "data" in data and data["data"]:
                return data["data"][0].get("embedding")
            return data.get("embedding")

        except Exception as e:
            utils.log_message(f"RAG Embedding Error: {e}")
            return None

    def ingest_knowledge_base(self):
        if not self.client or not self.kb_file:
            utils.log_message("RAG: Text Search Only mode active.")
            self.is_ready = True
            return

        try:
            current_mtime = os.path.getmtime(self.kb_file)
        except FileNotFoundError:
            utils.log_message("RAG: KB file not found. Text Search Only mode active.")
            self.is_ready = True
            return

        if current_mtime == self.last_load_time:
            try:
                if self.collection.count() > 0:
                    self.is_ready = True
                    return
            except Exception as e:
                utils.log_message(f"RAG collection count error: {e}")

        utils.log_message("Starting RAG: Indexing Knowledge Base...")
        self.is_ready = False
        self._load_text_chunks()
        
        if not self.kb_chunks: 
            self.is_ready = True
            return

        try:
            # 433: Embeddings cache — the chunk hash is also the ID in the Chroma collection,
            # so unchanged chunks need not be embedded again (expensive on NPU/CPU)
            cached: dict = {}
            try:
                if self.collection:
                    all_hashes = [hashlib.md5(c.encode()).hexdigest() for c in self.kb_chunks]
                    got = self.collection.get(ids=all_hashes, include=['embeddings'])
                    got_embs = got.get('embeddings')
                    if got_embs is not None:
                        cached = {cid: emb for cid, emb in zip(got.get('ids', []), got_embs)
                                  if emb is not None and len(emb)}
            except Exception as ce:
                utils.log_message(f"RAG: embedding cache lookup failed ({ce}) — full re-embed")

            reused = 0
            ids, documents, embeddings, metadatas = [], [], [], []

            for i, chunk in enumerate(self.kb_chunks):
                if not self.client: break
                chunk_id = hashlib.md5(chunk.encode()).hexdigest()
                emb = cached.get(chunk_id)
                if emb is not None:
                    reused += 1
                else:
                    emb = self._get_embedding(chunk)
                if emb is not None and len(emb):
                    ids.append(chunk_id)
                    documents.append(chunk)
                    embeddings.append(list(emb))
                    metadatas.append({"source": "kb_file", "index": i})
                else:
                    if not self.client: break

            if reused:
                utils.log_message(f"RAG: reused {reused}/{len(self.kb_chunks)} cached embeddings")

            if ids and self.client:
                with self.db_lock:
                    utils.log_message("RAG: Acquiring DB lock for write...")
                    try:
                        self.client.delete_collection(self.collection_name)
                        self.collection = self.client.get_or_create_collection(name=self.collection_name, metadata={"hnsw:space": "cosine"})
                        self.collection.add(ids=ids, documents=documents, embeddings=embeddings, metadatas=metadatas)
                        utils.log_message(f"RAG: Successfully indexed {len(ids)} chunks.")
                    except Exception as db_e:
                         utils.log_message(f"RAG DB Write Error: {db_e}")
                         raise db_e
            else:
                utils.log_message("RAG: Using Text Search Only (No embeddings generated).")
            
            self.last_load_time = current_mtime
            self.is_ready = True
            
        except Exception as e:
            utils.log_message(f"RAG Ingest Error: {e}")
            self.is_ready = True

    def _text_fallback(self, query, limit=3):
        if not self.kb_chunks: return "KB Empty."
        q_lower = query.lower()
        q_terms = q_lower.split()
        if not q_terms: return "No text match found."

        idf = self._idf
        scored = []

        for chunk in self.kb_chunks:
            c_lower = chunk.lower()
            c_words = c_lower.split()
            c_len = max(len(c_words), 1)

            score = 0.0
            for term in q_terms:
                tf = c_lower.count(term) / c_len
                score += tf * idf.get(term, 1.0)

            if score <= 0:
                continue

            # Phrase match bonus
            if len(q_terms) > 1 and q_lower in c_lower:
                score *= 3.0

            # Header line bonus — match on ##, FILE:, CONTEXT: lines
            for line in chunk.splitlines():
                ls = line.strip().lower()
                if ls.startswith(('#', 'file:', 'context:')):
                    if any(t in ls for t in q_terms):
                        score *= 2.0
                        break

            scored.append((score, chunk))

        scored.sort(key=lambda x: x[0], reverse=True)

        # 510: the relevance filter must apply here too. A non-zero score means
        # nothing by itself — a Czech preposition ("na", "s") hits almost
        # everything, so even a completely unrelated query got an answer. We require
        # at least one MEANINGFUL term from the query to appear in the chunk.
        significant = [t for t in q_terms if len(t) >= 4]
        if significant:
            scored = [(s, c) for s, c in scored
                      if any(t in c.lower() for t in significant)]

        results = [x[1] for x in scored[:limit]]

        if results: return "\n\n".join(results)
        return "No text match found."
    
    def get_metrics(self):
        avg_lat = 0
        if self.stats["latencies"]:
            avg_lat = sum(self.stats["latencies"]) / len(self.stats["latencies"])
        
        return {
            "rag_model": self.stats["model_name"],
            "rag_total_vectors": self.stats["total_embeddings"],
            "rag_last_time": f"{self.stats['last_latency']:.3f}s",
            "rag_avg_time": f"{avg_lat:.3f}s",
            "rag_db_items": self.collection.count() if (self.client and self.collection) else 0,
            "rag_chunks_loaded": len(self.kb_chunks)
        }

    def _rerank_docs(self, query, docs, dists, n_results):
        """511/515: Re-ranks the documents and remembers the citations (512).

        A failure must not break the search — without re-ranking the result is
        worse, but still usable.
        """
        try:
            from . import rag_utils
            cands = [{"doc": d, "distance": (dists[i] if dists and i < len(dists) else None)}
                     for i, d in enumerate(docs)]
            top = rag_utils.rerank(query, cands, top_n=n_results)
            self.last_citations = rag_utils.build_citations(top)
            return [c['doc'] for c in top]
        except Exception as e:
            utils.log_message(f"RAG rerank failed: {e}")
            return docs[:n_results]

    def search(self, query, n_results=3, max_distance=None):
        """510: Returns only chunks that really relate to the query.

        Top-N used to be returned always — even when the nearest chunk had
        nothing to do with the query. The model then took it as context and got
        confused. Better empty than unrelated context: without it the model says
        "I don't know", with it the model invents an answer based on unrelated text.

        The collection uses cosine distance (0 = identical, 1 = unrelated).
        """
        if not self.is_ready:
            return self._text_fallback(query, n_results)

        limit = RAG_MAX_DISTANCE if max_distance is None else max_distance
        if self.client and self.collection:
            try:
                emb = self._get_embedding(query)

                if emb:
                    with self.db_lock:
                        # 515: take a wider selection and re-rank — vectors give a rough
                        # order, a literal match (hostname, error code) corrects it.
                        res = self.collection.query(
                            query_embeddings=[emb], n_results=max(n_results * 4, 12),
                            include=['documents', 'distances'])
                        docs, dists = filter_by_distance(res, limit)
                        if docs:
                            docs = self._rerank_docs(query, docs, dists, n_results)
                            self.stats['rag_filtered'] = self.stats.get('rag_filtered', 0) + \
                                (len((res or {}).get('documents', [[]])[0] or []) - len(docs))
                            return "\n\n".join(docs)
                        if dists is not None:
                            # Something was found, but nothing close enough — silence is
                            # the right answer, not reaching for the fallback.
                            utils.log_message(
                                f"RAG: dropped everything, nearest distance "
                                f"{min(dists):.2f} > threshold {limit}")
                            return ""
            except Exception as e:
                utils.log_message(f"RAG Vector Search failed: {e}")

        return self._text_fallback(query, n_results)

rag_system = RAGEngine()
