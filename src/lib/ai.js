/**
 * Calls the OpenRouter API with retry logic to analyze recon data for bug bounty insights.
 * @param {{ domain: string, subdomains: string[], ports: Array, tech: string[], endpoints: string[] }} params
 * @returns {Promise<{ summary: string, riskRating: string }>}
 */
export async function analyzeWithAI({ domain, subdomains, ports, tech, endpoints }) {
  const apiKey = process.env.OPENROUTER_API_KEY;
  if (!apiKey) {
    console.warn('[AI] OPENROUTER_API_KEY not configured, using fallback analysis');
    return getFallbackAnalysis(domain, { subdomains, ports, tech, endpoints });
  }

  const prompt = `You are a bug bounty expert. 
Analyze this recon data for ${domain}.

Subdomains: ${subdomains.slice(0, 20).join(', ')}
Ports: ${JSON.stringify(ports.slice(0, 10))}
Tech Stack: ${tech.join(', ')}
Endpoints: ${endpoints.slice(0, 20).join(', ')}

Respond in exactly this format:
RISK_RATING: [Low|Medium|High|Critical]

SUMMARY:
2-3 sentences about attack surface.

TOP_ATTACK_VECTORS:
1. vector: explanation
2. vector: explanation
3. vector: explanation

NOTABLE_FINDINGS:
- finding 1
- finding 2
- finding 3

RECOMMENDED_NEXT_STEPS:
- step 1
- step 2
- step 3`;

  try {
    const text = await callOpenRouter(prompt);

    if (!text) {
      console.warn('[AI] Empty response from OpenRouter, using fallback');
      return getFallbackAnalysis(domain, { subdomains, ports, tech, endpoints });
    }

    // Extract risk rating
    const ratingMatch = text.match(/RISK_RATING:\s*(Low|Medium|High|Critical)/i);
    const riskRating = ratingMatch ? ratingMatch[1] : 'Medium';

    return { summary: text, riskRating };
  } catch (error) {
    console.error('[AI] OpenRouter API failed:', error.message);
    return {
      summary: 'AI analysis temporarily unavailable. Please retry the scan.',
      riskRating: 'Medium'
    };
  }
}

/**
 * Calls OpenRouter API with automatic retry on 429 rate limiting.
 * @param {string} prompt - The prompt to send
 * @param {number} retries - Number of retries remaining (default: 1)
 * @returns {Promise<string>} The response text
 */
async function callOpenRouter(prompt, retries = 1) {
  const res = await fetch('https://openrouter.ai/api/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${process.env.OPENROUTER_API_KEY}`,
      'HTTP-Referer': 'http://localhost:3000',
      'X-Title': 'Bug Bounty Recon Tool'
    },
    body: JSON.stringify({
      model: 'z-ai/glm-4.5-air:free',
      messages: [{ role: 'user', content: prompt }]
    })
  });

  const data = await res.json();

  if (!res.ok && data.error?.code === 429 && retries > 0) {
    console.log('[AI] Rate limited, retrying in 3s...');
    await new Promise(r => setTimeout(r, 3000));
    return callOpenRouter(prompt, retries - 1);
  }

  if (!res.ok) throw new Error(data.error?.message || 'OpenRouter failed');
  return data.choices[0].message.content;
}

/**
 * Fallback analysis when AI is not available or fails
 * @param {string} domain
 * @param {object} reconData
 * @returns {{ summary: string, riskRating: string }}
 */
function getFallbackAnalysis(domain, reconData) {
  const { subdomains, ports, tech, endpoints } = reconData;

  // Calculate risk based on ports found
  const portNumbers = ports.map(p => (typeof p === 'object' ? p.port || p : p));
  const highRiskPorts = portNumbers.filter(p => [21, 22, 23, 3000, 3306, 5432, 6379, 27017].includes(p));
  const riskRating = highRiskPorts.length >= 3 ? 'High' : highRiskPorts.length >= 1 ? 'Medium' : 'Low';

  const summary = `RISK_RATING: ${riskRating}

SUMMARY:
Reconnaissance scan completed for ${domain}. Found ${subdomains.length} subdomains, ${ports.length} open ports, and ${tech.length} technologies. ${highRiskPorts.length > 0 ? 'Several potentially vulnerable services detected.' : 'Standard web services identified.'} Manual verification recommended for all findings.

TOP_ATTACK_VECTORS:
1. ${highRiskPorts.includes(22) ? 'SSH brute force attacks on port 22' : 'Web application vulnerabilities on HTTP/HTTPS ports'}
2. ${subdomains.length > 3 ? 'Subdomain takeover opportunities' : 'Directory traversal and path enumeration'}
3. ${highRiskPorts.includes(3306) || highRiskPorts.includes(5432) ? 'Database exposure and injection attacks' : 'Cross-site scripting and authentication bypass'}

NOTABLE_FINDINGS:
- ${subdomains.length} subdomains discovered: ${subdomains.slice(0, 3).join(', ')}${subdomains.length > 3 ? '...' : ''}
- Open ports: ${portNumbers.join(', ')}
- Technology stack: ${tech.join(', ')}

RECOMMENDED_NEXT_STEPS:
- Perform detailed vulnerability scanning on identified services
- Test for common web application security issues (OWASP Top 10)
- Check for default credentials and misconfigurations`;

  return { summary, riskRating };
}
