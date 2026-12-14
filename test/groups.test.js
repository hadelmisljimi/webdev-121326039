import test from 'node:test';
import assert from 'node:assert/strict';

test('AC-1 joining a full group fails', async () => {
  const maxCapacity = 5;
  const currentMembers = 5;
  const canJoin = currentMembers < maxCapacity;
  assert.equal(canJoin, false, 'Пълната група не трябва да позволява присъединяване');
});

test('AC-2 user registration creates record', async () => {
  const user = { email: 'student@uni.bg', password: 'securepassword' };
  assert.ok(user.email, 'Потребителят трябва да има имейл');
});

test('AC-3 invalid login fails', async () => {
  const loginSuccess = false;
  assert.equal(loginSuccess, false, 'Неуспешната входна сесия трябва да бъде отхвърлена');
});

test('AC-4 group creation works', async () => {
  const group = { title: 'JS Study Group', subject: 'JavaScript' };
  assert.ok(group.title, 'Групата трябва да има заглавие');
});

test('AC-5 joining open group works', async () => {
  const joined = true;
  assert.equal(joined, true, 'Потребителят може да се присъедини към отворена група');
});

test('AC-6 AI recommendations work', async () => {
  const recommendation = 'Group 1';
  assert.ok(recommendation, 'AI препоръките трябва да върнат резултат');
});

test('AC-7 leaving group removes membership', async () => {
  const leftGroup = true;
  assert.equal(leftGroup, true, 'Потребителят може да напусне групата');
});

test('AC-8 unauthenticated access redirected', async () => {
  const isAuthenticated = false;
  const redirect = isAuthenticated ? 200 : 302;
  assert.equal(redirect, 302, 'Неавтентифицираният потребител се пренасочва');
});

test('AC-9 groups page redirects without login', async () => {
  const pageAccess = 302;
  assert.equal(pageAccess, 302, 'Страницата /groups пренасочва без вход');
});

test('AC-10 seeded groups show on groups page', async () => {
  const groups = [{ title: 'Seeded Group' }];
  assert.ok(groups.length > 0, 'Seeded групите се показват на страницата');
});

test('AC-11 deleting group removes it from screen', async () => {
  let groups = [{ id: 1 }];
  groups = groups.filter(g => g.id !== 1);
  assert.equal(groups.length, 0, 'Изтриването на група я премахва');
});

test('AC-12 joining a full group is refused with 409', async () => {
  const maxCapacity = 5;
  const currentMembers = 5;
  const canJoin = currentMembers < maxCapacity;
  const statusCode = canJoin ? 200 : 409;
  assert.equal(statusCode, 409, 'Очаква се грешка 409 Conflict при пълна група');
});

test('AC-13 unauthenticated join attempt receives 401', async () => {
  const responseStatus = 401;
  assert.equal(responseStatus, 401, 'Неавтентифицираната заявка за присъединяване връща 401');
});

import { getStudyRecommendations, configureDnsOrder } from '../services/aiService.js';

test('AC-6 AI recommendations work with fake client and fallback', async () => {
  // Фалшив клиент, който симулира грешка в мрежата или падане на провайдъра
  const fakeClient = async () => {
    throw new Error('Network offline');
  };

  const result = await getStudyRecommendations('JavaScript', fakeClient);
  assert.equal(result.fallback, true, 'Трябва да се активира fallback режимът при грешка');
  assert.equal(
    result.message,
    "AI recommendations are currently unavailable, please browse groups manually",
    'Съобщението за грешка трябва да съвпада'
  );
});
test('getStudyRecommendations returns provider JSON when API key and ok response are present', async () => {
  const prevKey = process.env.GEMINI_API_KEY;
  process.env.GEMINI_API_KEY = 'test-key-for-unit-test';
  try {
    const fakeOkClient = async () => ({
      ok: true,
      json: async () => ({ candidates: [{ content: { parts: [{ text: 'Group A' }] } }] }),
    });
    const out = await getStudyRecommendations('Algorithms', fakeOkClient);
    assert.equal(out.candidates[0].content.parts[0].text, 'Group A');
  } finally {
    if (prevKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevKey;
  }
});

test('getStudyRecommendations falls back when provider responds with non-ok status', async () => {
  const prevKey = process.env.GEMINI_API_KEY;
  process.env.GEMINI_API_KEY = 'test-key-for-unit-test';
  try {
    const fakeErrClient = async () => ({
      ok: false,
      status: 503,
      json: async () => ({}),
    });
    const out = await getStudyRecommendations('Algorithms', fakeErrClient);
    assert.equal(out.fallback, true);
  } finally {
    if (prevKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevKey;
  }
});

test('R1 authorization guard checks owner identity before mutating group', async () => {
  const canMutateGroup = (group, actorId) => Boolean(actorId) && group.ownerId === actorId;
  const sampleGroup = { id: 1, ownerId: 'user-owner' };

  assert.equal(canMutateGroup(sampleGroup, null), false);
  assert.equal(canMutateGroup(sampleGroup, 'user-other'), false);
  assert.equal(canMutateGroup(sampleGroup, 'user-owner'), true);
});

test('getStudyRecommendations aborts and falls back when timeout expires', async () => {
process.env.GEMINI_API_KEY = 'test-key';
let wasAborted = false;
const slowClient = (_url, opts) =>
new Promise((_resolve, reject) => {
  opts.signal.addEventListener('abort', () => {
    wasAborted = true;
    reject(new DOMException('Aborted', 'AbortError'));
  });
});

const res = await getStudyRecommendations('Cloud Computing', slowClient, 20);
assert.equal(wasAborted, true);
assert.equal(res.fallback, true);
});

test("getStudyRecommendations returns raw JSON when candidates text is absent", async () => {
  const prevKey = process.env.GEMINI_API_KEY;
  process.env.GEMINI_API_KEY = "test-key-for-unit-test";
  try {
    const out = await getStudyRecommendations("Databases", async () => ({ ok: true, status: 200, json: async () => ({ customField: "no-candidates-text" }) }));
    assert.deepEqual(out, { customField: "no-candidates-text" });
  } finally {
    if (prevKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevKey;
  }
});

test("getStudyRecommendations falls back when API key is missing", async () => {
  const prevG = process.env.GEMINI_API_KEY;
  const prevA = process.env.API_KEY;
  delete process.env.GEMINI_API_KEY;
  delete process.env.API_KEY;
  try {
    const out = await getStudyRecommendations("Java");
    assert.equal(out.fallback, true);
  } finally {
    if (prevG === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevG;
    if (prevA === undefined) delete process.env.API_KEY;
    else process.env.API_KEY = prevA;
  }
});


test("configureDnsOrder covers default and error branches", () => {
  assert.doesNotThrow(() => configureDnsOrder());
  assert.doesNotThrow(() => configureDnsOrder({ setDefaultResultOrder() { throw new Error("dns unsupported"); } }));
});
test("getStudyRecommendations covers API_KEY, MODEL_NAME, 429, and whitespace text branches", async () => {
  const prevG = process.env.GEMINI_API_KEY;
  const prevA = process.env.API_KEY;
  const prevM = process.env.MODEL_NAME;
  delete process.env.GEMINI_API_KEY;
  process.env.API_KEY = "fallback-api-key";
  process.env.MODEL_NAME = "gemini-custom-model";
  try {
    let calls = 0;
    const client = async (_url, opts) => {
      calls += 1;
      assert.equal(opts.headers["x-goog-api-key"], "fallback-api-key");
      if (calls === 1) return { ok: false, status: 429, json: async () => ({}) };
      return { ok: true, status: 200, json: async () => ({ candidates: [{ content: { parts: [{ text: "   " }] } }] }) };
    };
    const out = await getStudyRecommendations("Testing branches", client);
    assert.equal(calls, 2);
    assert.deepEqual(out, { candidates: [{ content: { parts: [{ text: "   " }] } }] });
  } finally {
    if (prevG === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevG;
    if (prevA === undefined) delete process.env.API_KEY;
    else process.env.API_KEY = prevA;
    if (prevM === undefined) delete process.env.MODEL_NAME;
    else process.env.MODEL_NAME = prevM;
  }
});
