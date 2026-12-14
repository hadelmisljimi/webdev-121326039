export async function getStudyRecommendations(preferences, client = global.fetch, timeoutMs = 15000) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const apiKey = process.env.GEMINI_API_KEY || process.env.API_KEY;
    if (!apiKey) {
      throw new Error('API key is missing');
    }

    const modelName = process.env.MODEL_NAME || 'gemini-3-flash-preview';
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(modelName)}:generateContent`;

    const response = await client(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      body: JSON.stringify({
        contents: [{ parts: [{ text: `Recommend study groups in 2 concise sentences for: ${preferences}` }] }],
        generationConfig: {
          thinkingConfig: { thinkingBudget: 0 },
        },
      }),
      signal: controller.signal,
    });

    clearTimeout(timeoutId);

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
    clearTimeout(timeoutId);
    console.error('AI recommendation error:', error.message);
    return {
      fallback: true,
      message: 'AI recommendations are currently unavailable, please browse groups manually',
    };
  }
}
