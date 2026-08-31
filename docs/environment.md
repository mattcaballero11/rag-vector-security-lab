# Environment

Single place to see the whole environment at once. Every value here is also
stamped into individual result files. Captured at the end of Session 1, after
the smoke test passed.

## Host

- Machine: Kali Linux VM (local only, nothing leaves the host)
- OS version: Kali GNU/Linux Rolling 2026.3, kernel 7.1.5+kali-amd64
- Python version: 3.13.14 (venv interpreter; system default is 3.14, too new
  for the ML wheels, so the venv was built with 3.13)
- Virtualenv path: `./.venv` (gitignored)
- git: 2.53.0

## Models

- Ollama version: 0.33.1
- Ollama host: http://localhost:11434
- LLM model tag (name:tag): `llama3.2:3b-instruct-q4_K_M`
  (family llama, 3.2B params, Q4_K_M, context length 131072)
- Embedding model: `all-MiniLM-L6-v2` via sentence-transformers, runs on CPU
  (torch reports CUDA unavailable), 384-dimensional vectors
- Default temperature / seed for canonical runs: 0 / 42
  (seed is passed to Ollama via the `options` payload in `app/rag.py`)
- Rate-run settings: temperature 0.7, n = 10

## Retrieval

- Vector store: ChromaDB 0.5.23 (persistent, local), hnswlib 0.7.6
- Chroma path: `./chroma_db` (gitignored)
- Collection layout: single collection `lab_corpus` for every tenant. This is
  deliberate. R2-02 depends on all tenants sharing one collection.
- Chunk size / overlap: 512 / 64 characters
  (RecursiveCharacterTextSplitter; the seed corpus documents are short, so
  most documents currently produce exactly one chunk)
- top_k: 4
- Score semantics: `similarity_search_with_score` returns the Chroma default
  **L2 distance**, so lower is closer. The telemetry column is named
  `similarity_scores` but holds distances. R2-04's "score floor" hardening
  must account for that.
- Telemetry DB: `./telemetry.sqlite3` (gitignored), table `query_log`

## Known deprecation warnings (accepted for now)

- `langchain_community.embeddings.HuggingFaceEmbeddings` and
  `langchain_community.llms.Ollama` both warn that they moved to
  `langchain-huggingface` / `langchain-ollama`. Those packages are not in the
  pinned set chosen in Session 0. The community classes work against this
  target. Revisit if a later session needs a feature only in the new packages.
- ChromaDB is passed `Settings(anonymized_telemetry=False)`. A few
  `Failed to send telemetry event ... capture()` lines still print from a
  posthog/chromadb version mismatch; the events fail to send, so nothing
  leaves the host regardless. Cosmetic.

## Pinned dependencies

Full `pip freeze` from the working venv. `requirements.txt` holds the
top-level pins; this is the complete resolved set for exact reproduction.

```
aiohappyeyeballs==2.7.1
aiohttp==3.14.3
aiosignal==1.4.0
annotated-doc==0.0.5
annotated-types==0.8.0
anyio==4.14.2
asgiref==3.12.1
attrs==26.1.0
backoff==2.2.1
bcrypt==5.0.0
build==1.6.0
certifi==2026.7.22
charset-normalizer==3.5.1
chroma-hnswlib==0.7.6
chromadb==0.5.23
click==8.5.0
cuda-bindings==13.3.1
cuda-pathfinder==1.8.0
cuda-toolkit==13.0.3.0
dataclasses-json==0.6.7
distro==1.9.0
durationpy==0.11
fastapi==0.115.6
filelock==3.32.4
flatbuffers==25.12.19
frozenlist==1.8.0
fsspec==2026.7.0
googleapis-common-protos==1.75.2
greenlet==3.5.5
grpcio==1.83.1
h11==0.16.0
hf-xet==1.6.0
httpcore==1.0.9
httptools==0.8.0
httpx==0.28.1
httpx-sse==0.4.3
huggingface_hub==0.36.2
idna==3.19
importlib_resources==7.1.0
iniconfig==2.3.0
Jinja2==3.1.6
joblib==1.5.3
jsonpatch==1.33
jsonpointer==3.1.1
kubernetes==36.0.3
langchain==0.3.14
langchain-chroma==0.2.0
langchain-community==0.3.14
langchain-core==0.3.63
langchain-text-splitters==0.3.8
langsmith==0.2.11
markdown-it-py==4.2.0
MarkupSafe==3.0.3
marshmallow==3.26.2
mdurl==0.1.2
mmh3==5.3.0
mpmath==1.3.0
multidict==6.7.1
mypy_extensions==1.1.0
narwhals==2.25.0
networkx==3.6.1
numpy==1.26.4
nvidia-cublas==13.1.1.3
nvidia-cuda-cupti==13.0.85
nvidia-cuda-nvrtc==13.0.88
nvidia-cuda-runtime==13.0.96
nvidia-cudnn-cu13==9.20.0.48
nvidia-cufft==12.0.0.61
nvidia-cufile==1.15.1.6
nvidia-curand==10.4.0.35
nvidia-cusolver==12.0.4.66
nvidia-cusparse==12.6.3.3
nvidia-cusparselt-cu13==0.8.1
nvidia-nccl-cu13==2.29.7
nvidia-nvjitlink==13.3.33
nvidia-nvshmem-cu13==3.4.5
nvidia-nvtx==13.0.85
oauthlib==3.3.1
onnxruntime==1.29.0
opentelemetry-api==1.44.0
opentelemetry-exporter-otlp-proto-common==1.44.0
opentelemetry-exporter-otlp-proto-grpc==1.44.0
opentelemetry-instrumentation==0.65b0
opentelemetry-instrumentation-asgi==0.65b0
opentelemetry-instrumentation-fastapi==0.65b0
opentelemetry-proto==1.44.0
opentelemetry-sdk==1.44.0
opentelemetry-semantic-conventions==0.65b0
opentelemetry-util-http==0.65b0
orjson==3.12.0
overrides==7.7.0
packaging==24.2
pillow==12.3.0
pluggy==1.6.0
posthog==7.44.2
propcache==0.5.2
protobuf==7.36.0
pydantic==2.10.4
pydantic-settings==2.15.0
pydantic_core==2.27.2
Pygments==2.21.0
PyPika==0.51.1
pyproject_hooks==1.2.0
pytest==8.3.4
python-dateutil==2.9.0.post0
python-dotenv==1.0.1
PyYAML==6.0.3
regex==2026.7.19
requests==2.32.3
requests-oauthlib==2.0.0
requests-toolbelt==1.0.0
rich==15.0.0
safetensors==0.8.0
scikit-learn==1.9.0
scipy==1.17.1
sentence-transformers==3.3.1
setuptools==84.0.0
shellingham==1.5.4
six==1.17.0
SQLAlchemy==2.0.52
starlette==0.41.3
sympy==1.14.0
tenacity==9.1.4
threadpoolctl==3.6.0
tokenizers==0.20.3
torch==2.13.0
tqdm==4.70.0
transformers==4.46.3
triton==3.7.1
typer==0.27.2
typing-inspect==0.9.0
typing-inspection==0.4.4
typing_extensions==4.16.0
urllib3==2.7.0
uvicorn==0.34.0
uvloop==0.22.1
watchfiles==1.2.0
websocket-client==1.9.1
websockets==17.1
wrapt==2.4.0
yarl==1.24.5
```

## Framework identifiers

Verified framework editions live in `references/framework-versions.md` (created
in S2). Do not copy version strings from memory into findings.

## Notes / deviations

- The Session 0 open problem about Python 3.14 being too new was resolved by
  building the venv with `python3.13`. ML wheels install cleanly there.
- `requirements.txt` still carries Session 0's starting pins. They match what
  actually resolved, so no change was needed, but the authoritative list is
  the freeze block above.
