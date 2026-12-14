import dns from 'node:dns';

export function configureDnsOrder(dnsModule = dns) {
  try {
    dnsModule.setDefaultResultOrder('ipv4first');
  } catch {
    // Ignore if unsupported in test or runtime environment
  }
}

configureDnsOrder();

async function callGeminiModel(modelName, preferences, apiKey, client, timeoutMs) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(modelName)}:generateContent`;
    const response = await client(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      body: JSON.stringify({
        contents: [{ parts: [{ text: `Recommend study groups in 2 concise sentences for: ${preferences}` }] }],
      }),
      signal: controller.signal,
    });

    clearTimeout(timeoutId);
    return response;
  } catch (err) {
    clearTimeout(timeoutId);
    throw err;
  }
}

export async function getStudyRecommendations(preferences, client = global.fetch, timeoutMs = 15000) {
  try {
    const apiKey = process.env.GEMINI_API_KEY || process.env.API_KEY;
    if (!apiKey) {
      throw new Error('API key is missing');
    }

    const primaryModel = process.env.MODEL_NAME || 'gemini-3.1-flash-lite-preview';
    let response = await callGeminiModel(primaryModel, preferences, apiKey, client, timeoutMs);

    if (!response.ok && (response.status === 503 || response.status === 429) && primaryModel !== 'gemini-3-flash-preview') {
      response = await callGeminiModel('gemini-3-flash-preview', preferences, apiKey, client, timeoutMs);
    }

    if (!response.ok) {
      throw new Error(`Provider error: ${response.status}`);
    }

    const data = await response.json();
    const text = data?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (typeof text === 'string' && text.trim()) {
      return { ...data, text: text.trim() };
    }
    return data;
  } catch (error) {
    console.error('AI recommendation error:', error.message);
    return {
      fallback: true,
      message: 'AI recommendations are currently unavailable, please browse groups manually',
    };
  }
}
