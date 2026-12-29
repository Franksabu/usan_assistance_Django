from pathlib import Path
from pyshacl import validate
from rdflib import Graph

BASE_DIR = Path(__file__).resolve().parents[3]
SEMANTIC_DIR = BASE_DIR / "data" / "semantic"

def load_kg() -> Graph:
    g = Graph()
    kg_path = SEMANTIC_DIR / "usan_kg.ttl"
    if kg_path.exists() and kg_path.stat().st_size > 0:
        g.parse(kg_path, format="turtle")
    return g

def validate_shacl():
    kg_path = SEMANTIC_DIR / "usan_kg.ttl"
    shapes_path = SEMANTIC_DIR / "shapes.ttl"
    if not (kg_path.exists() and shapes_path.exists()):
        return False, "Fichiers RDF/SHACL manquants"
    conforms, _, report_text = validate(
        str(kg_path),
        shacl_graph=str(shapes_path),
        data_graph_format="turtle",
        shacl_graph_format="turtle",
    )
    return bool(conforms), report_text

def run_sparql(query: str):
    g = load_kg()
    results = []
    for row in g.query(query):
        results.append([str(col) for col in row])
    return results
