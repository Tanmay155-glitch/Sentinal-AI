"""
Sentinel AI — Automated ML & ONNX Model Verification Test Suite
==============================================================
Validates:
1. Model binary existence and integrity at src-tauri/models/detector.onnx
2. ONNX session loading and float32[1, 10] input tensor contract
3. Inference correctness on synthetic benign vs malicious vectors
4. Sub-2.4ms single-sample inference latency requirement
"""

import os
import time
import pytest
import numpy as np

# Path to the ONNX model embedded in the Tauri desktop application
MODEL_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "src-tauri", "models", "detector.onnx")
)

FEATURE_COLUMNS = [
    "is_signed",           # 0/1
    "path_reputation",     # 0.0 - 1.0
    "entropy",             # 0.0 - 8.0
    "registry_writes_sec", # >= 0
    "outbound_conn_sec",   # >= 0
    "file_writes_sec",     # >= 0
    "cpu_usage",           # 0 - 100
    "memory_mb",           # >= 0
    "threat_intel_match",  # 0/1
    "has_autorun",         # 0/1
]

CLASS_LABELS = [
    "Normal",
    "PUA",
    "Ransomware-like",
    "Trojan",
    "Unknown-suspicious",
]


def test_onnx_model_file_exists():
    """Verify that the compiled ONNX model exists in src-tauri/models."""
    assert os.path.exists(MODEL_PATH), f"ONNX model file not found at: {MODEL_PATH}"
    size_bytes = os.path.getsize(MODEL_PATH)
    assert size_bytes > 1024, f"ONNX model file is suspiciously small ({size_bytes} bytes)"


def test_onnx_model_session_and_signature():
    """Verify the ONNX model loads cleanly and matches the float32[1, 10] contract."""
    import onnxruntime as ort

    session = ort.InferenceSession(MODEL_PATH, providers=["CPUExecutionProvider"])
    assert session is not None, "Failed to instantiate onnxruntime InferenceSession"

    inputs = session.get_inputs()
    assert len(inputs) == 1, f"Expected exactly 1 input, got {len(inputs)}"
    input_tensor = inputs[0]
    assert input_tensor.name == "float_input", f"Expected input name 'float_input', got '{input_tensor.name}'"
    assert input_tensor.type == "tensor(float)", f"Expected tensor(float), got '{input_tensor.type}'"
    
    # Input shape should match [batch_size, 10]
    shape = input_tensor.shape
    assert len(shape) == 2, f"Expected 2D input tensor shape, got {shape}"
    assert shape[1] == 10 or shape[1] is None or shape[1] == "None", f"Expected 10 features, got {shape[1]}"

    outputs = session.get_outputs()
    output_names = [o.name for o in outputs]
    assert "output_label" in output_names or "output_probability" in output_names, (
        f"Expected 'output_label' or 'output_probability' in outputs, got {output_names}"
    )


def test_benign_system_process_vector():
    """Verify that a signed, canonical system process is classified as Normal."""
    import onnxruntime as ort

    session = ort.InferenceSession(MODEL_PATH, providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name

    # Benign system binary features (e.g. svchost.exe in System32)
    benign_vector = np.array([[
        1.0,   # is_signed: Yes
        1.0,   # path_reputation: High (System32)
        4.15,  # entropy: Standard uncompressed
        0.0,   # registry_writes_sec: 0
        0.0,   # outbound_conn_sec: 0
        0.0,   # file_writes_sec: 0
        1.5,   # cpu_usage: Minimal
        35.0,  # memory_mb: Standard 35MB
        0.0,   # threat_intel_match: None
        0.0,   # has_autorun: No
    ]], dtype=np.float32)

    outputs = session.run(None, {input_name: benign_vector})
    
    # Check prediction
    output_label = outputs[0]
    predicted_class_id = int(output_label[0]) if isinstance(output_label[0], (np.integer, int)) else output_label[0]
    
    # Normal is class index 0 or string 'Normal'
    if isinstance(predicted_class_id, int):
        assert predicted_class_id == 0, f"Benign vector should yield class 0 (Normal), got {predicted_class_id}"
    else:
        assert str(predicted_class_id) == "Normal", f"Benign vector should yield 'Normal', got {predicted_class_id}"


def test_ransomware_threat_vector():
    """Verify that an unsigned, high-entropy, rapid-disk-write process is classified as Malicious."""
    import onnxruntime as ort

    session = ort.InferenceSession(MODEL_PATH, providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name

    # Ransomware features (packed, temp path, encrypted disk bursts)
    ransomware_vector = np.array([[
        0.0,   # is_signed: No (unsigned)
        0.05,  # path_reputation: Extremely low (%TEMP%)
        7.88,  # entropy: High packed/encrypted
        18.0,  # registry_writes_sec: Rapid key tampering
        12.0,  # outbound_conn_sec: C2 beaconing
        95.0,  # file_writes_sec: Rapid encryption writes
        88.0,  # cpu_usage: High spike
        450.0, # memory_mb: 450MB
        1.0,   # threat_intel_match: Flagged IOC
        1.0,   # has_autorun: Persisted
    ]], dtype=np.float32)

    outputs = session.run(None, {input_name: ransomware_vector})
    output_label = outputs[0]
    predicted_class_id = int(output_label[0]) if isinstance(output_label[0], (np.integer, int)) else output_label[0]

    # Must NOT be Normal (0)
    if isinstance(predicted_class_id, int):
        assert predicted_class_id != 0, f"Ransomware vector must not be classified as Normal (0), got {predicted_class_id}"
    else:
        assert str(predicted_class_id) != "Normal", f"Ransomware vector must not be classified as 'Normal', got {predicted_class_id}"


def test_inference_latency_benchmark():
    """Benchmark inference latency: assert single-sample inference time is < 2.4 ms."""
    import onnxruntime as ort

    session = ort.InferenceSession(MODEL_PATH, providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name

    test_input = np.random.rand(1, 10).astype(np.float32)

    # Warmup runs
    for _ in range(10):
        session.run(None, {input_name: test_input})

    # Benchmark 100 samples
    n_iterations = 100
    start = time.perf_counter()
    for _ in range(n_iterations):
        session.run(None, {input_name: test_input})
    total_elapsed = time.perf_counter() - start

    avg_ms = (total_elapsed / n_iterations) * 1000.0
    print(f"\n[ONNX Benchmark] Average single-sample inference time: {avg_ms:.3f} ms (Target: < 2.400 ms)")

    assert avg_ms < 2.4, f"Average inference time ({avg_ms:.3f} ms) exceeds requirement of < 2.4 ms"


if __name__ == "__main__":
    print("=" * 60)
    print("  Sentinel AI — ONNX Model Verification & Benchmarks")
    print("=" * 60)
    try:
        test_onnx_model_file_exists()
        print("[PASS] test_onnx_model_file_exists")
        test_onnx_model_session_and_signature()
        print("[PASS] test_onnx_model_session_and_signature")
        test_benign_system_process_vector()
        print("[PASS] test_benign_system_process_vector")
        test_ransomware_threat_vector()
        print("[PASS] test_ransomware_threat_vector")
        test_inference_latency_benchmark()
        print("[PASS] test_inference_latency_benchmark")
        print("\nAll ONNX model tests passed successfully!")
    except Exception as e:
        print(f"\n[FAIL] Test error: {e}")
        raise
