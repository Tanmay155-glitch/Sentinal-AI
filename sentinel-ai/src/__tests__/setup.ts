import "@testing-library/react";

// Mock resize observer which recharts depends on
class ResizeObserverMock {
  observe() {}
  unobserve() {}
  disconnect() {}
}

window.ResizeObserver = ResizeObserverMock;
