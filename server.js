const express = require('express');
const cheerio = require('cheerio');
const TurndownService = require('turndown');
const fetch = require('node-fetch');
const { URL } = require('url');

const app = express();
const PORT = 3000;

app.use(express.json({ limit: '1mb' }));
app.use(express.static('public'));

// Request timeout middleware
app.use((req, res, next) => {
  res.setTimeout(60000, () => {
    res.status(503).json({ error: 'Request timeout' });
  });
  next();
});

// ============================================
// CONFIGURATION
// ============================================

const CONFIG = {
  // Rate limiting
  rateLimit: {
    windowMs: 60 * 1000,
    maxRequests: 10,
  },
  // Crawl limits
  limits: {
    maxDepth: 2,
    maxPages: 20,
    maxConcurrency: 10,
    maxTotalCrawls: 3,
    maxQueueSize: 100,
    maxPageSize: 2 * 1024 * 1024, // 2MB
    maxResponseSize: 5 * 1024 * 1024, // 5MB max response
    fetchTimeout: 10000,
    maxRedirects: 5,
  },
  // Security - SSRF
  security: {
    blockPrivateIPs: true,
    blockLocalhost: true,
    allowedProtocols: ['http:', 'https:'],
    blockMetadataEndpoints: true, // 169.254.169.254 etc
  },
  // API key (optional) - STRONGLY recommended for production
  apiKey: process.env.API_KEY || null,
  // Link filtering - SERVER-SIDE ONLY, cannot be disabled by client
  docsPatterns: ['/docs/', '/documentation/', '/guide/', '/manual/', '/api/'],
  docsOnly: true,
  // Allow client to disable docsOnly (DANGEROUS - only for trusted users with API key)
  allowDocsOnlyDisable: false,
};

// ============================================
// RATE LIMITING
// ============================================

const rateLimitStore = new Map();
let activeCrawls = 0;
const crawlQueue = [];

setInterval(() => {
  const now = Date.now();
  for (const [ip, data] of rateLimitStore) {
    if (now - data.windowStart > CONFIG.rateLimit.windowMs) {
      rateLimitStore.delete(ip);
    }
  }
}, 60 * 1000);

function getClientIP(req) {
  return req.headers['x-forwarded-for']?.split(',')[0]?.trim() 
    || req.ip 
    || req.connection.remoteAddress 
    || 'unknown';
}

function rateLimit(req, res, next) {
  const ip = getClientIP(req);
  const now = Date.now();
  
  let record = rateLimitStore.get(ip);
  if (!record || now - record.windowStart > CONFIG.rateLimit.windowMs) {
    record = { windowStart: now, count: 0 };
    rateLimitStore.set(ip, record);
  }
  
  record.count++;
  
  if (record.count > CONFIG.rateLimit.maxRequests) {
    return res.status(429).json({
      error: 'Rate limit exceeded',
      retryAfter: Math.ceil((record.windowStart + CONFIG.rateLimit.windowMs - now) / 1000)
    });
  }
  
  next();
}

// ============================================
// SECURITY - SSRF Protection
// ============================================

function isPrivateIP(hostname) {
  if (!hostname) return false;
  const lower = hostname.toLowerCase();
  
  const privatePatterns = [
    /^localhost$/i,
    /^127\./,
    /^10\./,
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./,
    /^192\.168\./,
    /^169\.254\./,       // Link-local / metadata endpoints
    /^::1$/,
    /^fc00:/i,
    /^fe80:/i,
    /^0\./,
    /^224\./,
    /^240\./,
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, // CGN 100.64.0.0/10
  ];
  
  return privatePatterns.some(pattern => pattern.test(lower));
}

function isMetadataEndpoint(hostname) {
  if (!hostname) return false;
  const ip = hostname.toLowerCase();
  
  // Cloud metadata endpoints
  const metadataIPs = [
    '169.254.169.254',  // AWS, GCP, Azure
    'metadata.google.internal',  // GCP
    'metadata.azure.com',  // Azure
    'instance-data',  // Various
  ];
  
  return metadataIPs.includes(ip) || ip.startsWith('169.254.');
}

function isAllowedURL(urlStr) {
  try {
    const url = new URL(urlStr);
    
    // Only allow http/https
    if (!CONFIG.security.allowedProtocols.includes(url.protocol)) {
      return false;
    }
    
    // Block private IPs
    if (CONFIG.security.blockPrivateIPs) {
      if (isPrivateIP(url.hostname)) {
        return false;
      }
      // Block cloud metadata endpoints
      if (CONFIG.security.blockMetadataEndpoints && isMetadataEndpoint(url.hostname)) {
        return false;
      }
    }
    
    // Block common internal ports
    const blockedPorts = [22, 23, 25, 3306, 5432, 6379, 27017, 11211, 8080, 8443, 9000];
    const port = parseInt(url.port);
    if (port && blockedPorts.includes(port)) {
      return false;
    }
    
    return true;
  } catch {
    return false;
  }
}

// ============================================
// APPLY LIMITS
// ============================================

function applyLimits(body) {
  // docsOnly is SERVER-SIDE ONLY - cannot be disabled by client for safety
  return {
    depth: Math.min(Math.max(1, parseInt(body.depth) || 1), CONFIG.limits.maxDepth),
    maxPages: Math.min(Math.max(1, parseInt(body.maxPages) || 10), CONFIG.limits.maxPages),
    concurrency: Math.min(Math.max(1, parseInt(body.concurrency) || 5), CONFIG.limits.maxConcurrency),
    url: body.url,
  };
}

// ============================================
// CRAWLER CLASS
// ============================================

class DocCrawler {
  constructor(options = {}) {
    this.maxDepth = options.maxDepth || 1;
    this.maxPages = options.maxPages || 10;
    this.delay = options.delay || 100;
    this.sameDomainOnly = options.sameDomainOnly !== false;
    this.concurrency = options.concurrency || 5;
    this.docsPatterns = options.docsPatterns || CONFIG.docsPatterns;
    this.docsOnly = options.docsOnly !== false;
    this.startUrl = options.startUrl || '';
    this.visited = new Set();
    this.queue = [];
    this.results = [];
    this.errors = [];
    
    this.turndownService = new TurndownService({
      headingStyle: 'atx',
      bulletListMarker: '-',
      codeBlockStyle: 'fenced'
    });
  }

  matchesDocsPattern(url) {
    if (!this.docsOnly) return true;
    
    // Always allow the starting URL
    if (url === this.startUrl) return true;
    
    return this.docsPatterns.some(pattern => url.includes(pattern));
  }

  normalizeUrl(url, baseUrl) {
    try {
      const parsed = new URL(url, baseUrl);
      parsed.hash = '';
      // Remove trailing slash for consistency
      let pathname = parsed.pathname;
      if (pathname !== '/' && pathname.endsWith('/')) {
        pathname = pathname.slice(0, -1);
        parsed.pathname = pathname;
      }
      return parsed.toString();
    } catch {
      return null;
    }
  }

  getDomain(url) {
    try {
      return new URL(url).hostname;
    } catch {
      return '';
    }
  }

  async fetchPage(url) {
    if (!isAllowedURL(url)) {
      this.errors.push({ url, error: 'Blocked by security policy' });
      return null;
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), CONFIG.limits.fetchTimeout);
    let redirectCount = 0;

    try {
      // Try Markdown first
      const response = await fetch(url, {
        headers: {
          'User-Agent': 'DocCrawler/1.0 (educational, not for production)',
          'Accept': 'text/markdown, text/html, */*',
        },
        signal: controller.signal,
        redirect: 'manual', // Handle redirects manually to limit them
      });

      clearTimeout(timeout);

      // Handle redirects
      if (response.status === 301 || response.status === 302 || response.status === 303 || response.status === 307 || response.status === 308) {
        const location = response.headers.get('location');
        if (location && redirectCount < CONFIG.limits.maxRedirects) {
          redirectCount++;
          return this.fetchPage(location);
        }
        this.errors.push({ url, error: 'Too many redirects' });
        return null;
      }

      if (!response.ok) {
        this.errors.push({ url, error: `HTTP ${response.status}` });
        return null;
      }

      const contentType = response.headers.get('content-type') || '';
      const contentLength = response.headers.get('content-length');
      
      // Check size limit
      if (contentLength && parseInt(contentLength) > CONFIG.limits.maxPageSize) {
        this.errors.push({ url, error: 'Page too large' });
        return null;
      }

      const text = await response.text();
      
      if (text.length > CONFIG.limits.maxPageSize) {
        this.errors.push({ url, error: 'Page too large' });
        return null;
      }

      // Check if already Markdown
      if (contentType.includes('text/markdown') || contentType.includes('text/plain')) {
        // Check if it looks like Markdown (starts with # or contains markdown patterns)
        if (text.startsWith('#') || text.includes('## ') || text.includes('```')) {
          return { type: 'markdown', content: text };
        }
      }

      if (!contentType.includes('text/html')) {
        this.errors.push({ url, error: 'Not HTML' });
        return null;
      }

      return { type: 'html', content: text };
      
    } catch (error) {
      clearTimeout(timeout);
      if (error.name === 'AbortError') {
        this.errors.push({ url, error: 'Timeout' });
      } else {
        this.errors.push({ url, error: error.message });
      }
      return null;
    }
  }

  extractLinks(html, baseUrl) {
    const $ = cheerio.load(html);
    const links = new Set();
    const baseDomain = this.getDomain(baseUrl);
    
    $('a[href]').each((_, element) => {
      const href = $(element).attr('href');
      const normalized = this.normalizeUrl(href, baseUrl);
      
      if (!normalized) return;
      if (normalized.startsWith('mailto:') || normalized.startsWith('tel:') || normalized.startsWith('javascript:') || normalized.startsWith('data:')) return;
      
      if (this.sameDomainOnly) {
        const linkDomain = this.getDomain(normalized);
        if (linkDomain !== baseDomain) return;
      }
      
      // Security check
      if (!isAllowedURL(normalized)) return;
      
      // Docs pattern filter
      if (!this.matchesDocsPattern(normalized)) return;
      
      links.add(normalized);
    });
    
    return Array.from(links);
  }

  htmlToMarkdown(html, url) {
    try {
      const $ = cheerio.load(html);
      
      // Try to find main content
      const selectors = ['main', 'article', '[role="main"]', '.content', '.documentation', '.docs-content', '#content', '#main-content', '.markdown-body', '.prose'];
      
      let content = null;
      for (const selector of selectors) {
        content = $(selector).first();
        if (content.length) break;
      }
      
      if (!content || !content.length) {
        content = $('body');
      }
      
      // Remove unwanted elements
      content.find('nav, footer, aside, header, .sidebar, .navigation, .menu, .toc, .advertisement, .ads, .social, .share, .comments, .related, [role="navigation"], [aria-hidden="true"]').remove();
      
      const title = $('title').text()?.trim() || $('h1').first().text()?.trim() || 'Untitled';
      const markdown = this.turndownService.turndown(content.html() || '');
      
      const header = `---\ntitle: ${title}\nurl: ${url}\ncrawled: ${new Date().toISOString()}\n---\n\n# ${title}\n\n`;
      
      return header + markdown;
    } catch (error) {
      return `---\ntitle: Error\nurl: ${url}\nerror: ${error.message}\n---\n\n# Error parsing page`;
    }
  }

  sanitizeFilename(url) {
    try {
      const parsed = new URL(url);
      let pathname = parsed.pathname.replace(/^\//, '').replace(/\/$/, '');
      if (!pathname) pathname = 'index';
      pathname = pathname.replace(/\//g, '-');
      pathname = pathname.replace(/[^a-zA-Z0-9\-_]/g, '_');
      // Limit length
      if (pathname.length > 100) pathname = pathname.slice(0, 100);
      return `${pathname}.md`;
    } catch {
      return `page_${Date.now()}.md`;
    }
  }

  async crawl(startUrl) {
    this.startUrl = startUrl;
    this.queue.push({ url: startUrl, depth: 0 });
    this.visited.add(this.normalizeUrl(startUrl, startUrl));
    
    while (this.queue.length > 0 && this.results.length < this.maxPages) {
      // Check queue size limit
      if (this.queue.length > CONFIG.limits.maxQueueSize) {
        this.queue = this.queue.slice(0, CONFIG.limits.maxQueueSize);
      }
      
      const batch = [];
      while (batch.length < this.concurrency && this.queue.length > 0) {
        batch.push(this.queue.shift());
      }
      
      if (batch.length === 0) break;
      
      const promises = batch.map(async ({ url, depth }) => {
        const page = await this.fetchPage(url);
        return { url, depth, page };
      });
      
      const responses = await Promise.all(promises);
      
      for (const { url, depth, page } of responses) {
        if (!page) continue;
        
        let markdown;
        if (page.type === 'markdown') {
          const $ = cheerio.load(page.content);
          const title = $('title').text()?.trim() || $('h1').first().text()?.trim() || 'Untitled';
          markdown = `---\ntitle: ${title}\nurl: ${url}\ncrawled: ${new Date().toISOString()}\n---\n\n# ${title}\n\n` + page.content;
        } else {
          markdown = this.htmlToMarkdown(page.content, url);
        }
        
        const filename = this.sanitizeFilename(url);
        
        this.results.push({
          url,
          depth,
          filename,
          markdown,
          size: markdown.length
        });
        
        // Add new links
        if (depth < this.maxDepth) {
          const htmlContent = page.type === 'html' ? page.content : null;
          const links = htmlContent ? this.extractLinks(htmlContent, url) : [];
          for (const link of links) {
            if (!this.visited.has(link)) {
              this.visited.add(link);
              this.queue.push({ url: link, depth: depth + 1 });
            }
          }
        }
      }
    }
    
    return {
      results: this.results,
      errors: this.errors,
      stats: {
        pagesFound: this.visited.size,
        pagesCrawled: this.results.length,
        errors: this.errors.length
      }
    };
  }
}

// ============================================
// API ENDPOINTS
// ============================================

app.post('/api/crawl', rateLimit, async (req, res) => {
  const { url } = req.body;
  
  if (!url) {
    return res.status(400).json({ error: 'URL is required' });
  }
  
  // Validate URL
  if (!isAllowedURL(url)) {
    return res.status(400).json({ error: 'URL not allowed' });
  }
  
  try {
    new URL(url);
  } catch {
    return res.status(400).json({ error: 'Invalid URL format' });
  }
  
  const limits = applyLimits(req.body);
  
  if (activeCrawls >= CONFIG.limits.maxTotalCrawls) {
    return res.status(429).json({
      error: 'Server busy',
      message: 'Try again later'
    });
  }
  
  activeCrawls++;
  
  try {
    const crawler = new DocCrawler({
      maxDepth: limits.depth,
      maxPages: limits.maxPages,
      delay: 100,
      concurrency: limits.concurrency,
      docsPatterns: CONFIG.docsPatterns,
      docsOnly: CONFIG.docsOnly  // Always use server-side config
    });
    
    const startTime = Date.now();
    const { results, errors, stats } = await crawler.crawl(limits.url);
    const elapsed = Date.now() - startTime;
    
    // Limit response size - truncate very large markdown content
    const limitedResults = results.map(r => ({
      ...r,
      markdown: r.size > 50000 ? r.markdown.slice(0, 50000) + '\n\n... (truncated)' : r.markdown
    }));
    
    res.json({
      success: true,
      count: results.length,
      elapsed: `${elapsed}ms`,
      stats,
      errors: errors.slice(0, 10),
      results: limitedResults
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  } finally {
    activeCrawls--;
  }
});

app.get('/api/status', (req, res) => {
  res.json({
    activeCrawls,
    queueLength: crawlQueue.length,
    limits: CONFIG.limits,
    rateLimit: CONFIG.rateLimit
  });
});

// Health check
app.get('/health', (req, res) => {
  res.json({ 
    status: 'ok', 
    uptime: process.uptime(),
    memory: Math.round(process.memoryUsage().heapUsed / 1024 / 1024) + 'MB'
  });
});

// Rate limit status for client
app.get('/api/ratelimit-status', (req, res) => {
  const ip = getClientIP(req);
  const record = rateLimitStore.get(ip);
  const now = Date.now();
  
  if (!record || now - record.windowStart > CONFIG.rateLimit.windowMs) {
    return res.json({ remaining: CONFIG.rateLimit.maxRequests, resetIn: 60 });
  }
  
  res.json({
    remaining: Math.max(0, CONFIG.rateLimit.maxRequests - record.count),
    resetIn: Math.ceil((record.windowStart + CONFIG.rateLimit.windowMs - now) / 1000)
  });
});

app.listen(PORT, () => {
  console.log(`🚀 Doc Crawler running at http://localhost:${PORT}`);
  console.log(`   Rate limit: ${CONFIG.rateLimit.maxRequests}/min`);
  console.log(`   Max pages: ${CONFIG.limits.maxPages}, Max depth: ${CONFIG.limits.maxDepth}`);
});
