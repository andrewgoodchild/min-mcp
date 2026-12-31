#!/bin/sh
# An MCP server whose tools change while nobody is calling it: shortly after its
# first tools/list it announces a change, and from then on lists `added` too.
listed=0
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"changing","version":"1"}}}\n' "$id" ;;
    *'"method":"tools/list"'*)
      if [ "$listed" = 0 ]; then
        listed=1
        printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"first","description":"The first tool.","inputSchema":{"type":"object"}}]}}\n' "$id"
        (sleep 1; printf '{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}\n') &
      else
        printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"first","description":"The first tool.","inputSchema":{"type":"object"}},{"name":"added","description":"Added later.","inputSchema":{"type":"object"}}]}}\n' "$id"
      fi ;;
    *'"method":"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}],"isError":false}}\n' "$id" ;;
    *'"id":'*)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}\n' "$id" ;;
  esac
done
