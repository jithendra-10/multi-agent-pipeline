"""A stand-in for 01-production-rag's guidance server: the same tool and output shape, no
index. Run as ``python tests/fixtures/guidance_server.py``."""

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

SHEETS = {
    "sql": "SQL_Injection_Prevention_Cheat_Sheet",
    "upload": "File_Upload_Cheat_Sheet",
}


def build_server() -> MCPServer:
    server = MCPServer("guidance-stand-in", log_level="WARNING")

    @server.tool()
    def search_docs(query: str, k: int = 5, version: str = "") -> str:
        """Search the stand-in guidance."""
        if not query.strip():
            raise ToolError("query is empty")
        hits = [doc for word, doc in SHEETS.items() if word in query.lower()][:k]
        return (
            "\n\n---\n\n".join(
                f"[{i}] {doc}\ndoc: {doc} (owasp)\nurl: https://example.test/{doc}.html\n\nadvice"
                for i, doc in enumerate(hits, 1)
            )
            or "no results"
        )

    return server


if __name__ == "__main__":
    build_server().run()
