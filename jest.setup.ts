// Hybrid post-quantum signatures make key generation and signing slower than Ed25519 alone, and the end-to-end
// tests make hundreds of them, so a test gets longer than jest's 5 seconds.
jest.setTimeout(60000);
