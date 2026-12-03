export type Rates = Record<string, number>;

export async function fetchRates(
  from: string,
  to: string[],
  fetchFn: typeof fetch = fetch,
): Promise<Rates> {
  const url = `https://playground.fastforex.io/proxy/api.fastforex.io/fetch-multi?from=${from}&to=${to.join(",")}`;
  const response = await fetchFn(url);
  if (!response.ok) {
    throw new Error(`Rates request failed: ${response.status}`);
  }
  const data = await response.json();
  if (!data?.results || typeof data.results !== "object") {
    throw new Error("Unexpected response shape");
  }
  return data.results as Rates;
}
