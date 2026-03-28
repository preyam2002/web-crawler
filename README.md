# Doc Crawler

A fast, parallel web crawler that converts documentation sites to Markdown for LLM consumption.

## Features

- **Parallel crawling** - Fetches multiple pages simultaneously (configurable concurrency)
- **BFS traversal** - Crawls N levels deep breadth-first
- **Smart extraction** - Finds main content areas, removes nav/footer/sidebar
- **Markdown-first** - Tries `Accept: text/markdown` header first (works with Cloudflare sites)
- **Clean UI** - Simple interface with copy/download buttons

## Quick Start

```bash
# Install dependencies
npm install

# Start server
node server.js

# Open browser
http://localhost:3000
```

## API Usage

```bash
curl -X POST http://localhost:3000/api/crawl \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://tailwindcss.com/docs/colors",
    "depth": 1,
    "maxPages": 10,
    "concurrency": 10
  }'
```

### Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `url` | required | Starting URL |
| `depth` | 1 | BFS depth levels |
| `maxPages` | 10 | Maximum pages to crawl |
| `concurrency` | 10 | Parallel requests |

### Response

```json
{
  "success": true,
  "count": 10,
  "elapsed": "2500ms",
  "results": [
    {
      "url": "https://example.com/docs",
      "depth": 0,
      "filename": "docs.md",
      "markdown": "...",
      "size": 12345
    }
  ]
}
```

## Programmatic Usage

```javascript
const crawler = new DocCrawler({
  maxDepth: 2,
  maxPages: 50,
  concurrency: 15,
  delay: 100
});

const results = await crawler.crawl('https://docs.example.com');
```

## Development

```bash
# Install
npm install

# Run
node server.js

# Test
curl http://localhost:3000
```

## License

MIT
