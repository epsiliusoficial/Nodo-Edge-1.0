

def test_hybrid_vector_search_can_retrieve_without_lexical_overlap(tmp_path):
    from nodo_edge.project_memory import ProjectMemoryService
    memory = ProjectMemoryService(tmp_path / "memory-vector-only.db")
    vector = [1.0] + [0.0] * 15
    memory.put(owner="principal", project_id="docs", entry_key="semantic-hit", title="Maintenance handbook",
               content="Checklist for keeping equipment reliable.", embedding=vector, embedding_model="test-embed-v1")
    result = memory.search(owner="principal", project_id="docs", query="totally unrelated words",
                           query_embedding=vector, embedding_model="test-embed-v1", limit=5, min_score=0.1)
    assert [item["entry_key"] for item in result["results"]] == ["semantic-hit"]
    assert result["results"][0]["lexical_relevance"] == 0.0
    assert result["results"][0]["vector_relevance"] == 1.0
    assert result["results"][0]["retrieval_mode"] == "hybrid_lexical_vector"
