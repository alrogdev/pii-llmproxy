"""Portable CPU ONNX runtime; no telemetry, logging, rules, or external gate.

Offsets are Python Unicode character indices, end-exclusive. Independent BIO
heads preserve cross-type overlaps. No calibrated confidence is returned.
"""
import hashlib
import json
from pathlib import Path
import threading

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer


def mask_text(text, entities, replacement="[PII]"):
    """Mask the union of entity intervals, including nested and adjacent spans."""
    if not isinstance(text, str) or not isinstance(replacement, str):
        raise TypeError("text and replacement must be strings")
    intervals = []
    for entity in sorted(entities, key=lambda e: (e["start"], e["end"])):
        start, end = entity["start"], entity["end"]
        if not isinstance(start, int) or not isinstance(end, int) or not 0 <= start < end <= len(text):
            raise ValueError("entity offsets are outside the input")
        if intervals and start <= intervals[-1][1]:
            intervals[-1][1] = max(intervals[-1][1], end)
        else:
            intervals.append([start, end])
    parts, cursor = [], 0
    for start, end in intervals:
        parts.extend([text[cursor:start], replacement])
        cursor = end
    return "".join(parts) + text[cursor:]


class PiiNER:
    """Load a downloaded A1 release directory. Calls are serialized per instance."""

    def __init__(self, model_dir, *, precision="int8", threads=1, verify=True):
        if precision not in ("int8", "fp32"):
            raise ValueError("precision must be int8 or fp32")
        if not isinstance(threads, int) or threads < 1:
            raise ValueError("threads must be a positive integer")
        self.path = Path(model_dir).expanduser().resolve()
        if verify:
            self._verify_assets(precision)
        config = json.loads((self.path / "inference_config.json").read_text())
        meta = json.loads((self.path / "model.json").read_text())
        self.types = tuple(meta["types"])
        if tuple(config["types"]) != self.types or len(self.types) != 25:
            raise ValueError("incompatible label order")
        self.length, self.stride = config["max_length"], config["stride"]
        self.tokenizer = Tokenizer.from_file(str(self.path / "tokenizer.json"))
        self.tokenizer.no_padding()
        self.tokenizer.enable_truncation(max_length=self.length, stride=self.stride)
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        options.inter_op_num_threads = 1
        options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        options.add_session_config_entry("session.intra_op.allow_spinning", "0")
        options.add_session_config_entry("session.inter_op.allow_spinning", "0")
        filename = "model.int8.onnx" if precision == "int8" else "model.onnx"
        self.session = ort.InferenceSession(str(self.path / "onnx" / filename),
            sess_options=options, providers=["CPUExecutionProvider"])
        self.input_names = {x.name for x in self.session.get_inputs()}
        self._lock = threading.Lock()

    def _verify_assets(self, precision):
        """Detect local corruption; hashes shipped beside files are not signatures."""
        manifest = json.loads((self.path / "asset_manifest.json").read_text())
        filename = "onnx/model.int8.onnx" if precision == "int8" else "onnx/model.onnx"
        for name in [filename, "tokenizer.json", "model.json", "inference_config.json"]:
            expected = manifest["files"][name]["sha256"]
            digest = hashlib.sha256()
            with (self.path / name).open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            if digest.hexdigest() != expected:
                raise ValueError(f"asset checksum mismatch: {name}")

    @classmethod
    def from_pretrained(cls, repo_or_path, *, revision=None, local_files_only=False, **kwargs):
        """Load a local folder, or download public model assets with huggingface_hub.

        Pin revision to a reviewed commit for reproducible remote downloads.
        No repository code is downloaded or executed by this method.
        """
        path = Path(repo_or_path).expanduser()
        if not path.is_dir():
            from huggingface_hub import snapshot_download
            graph = "model.int8.onnx" if kwargs.get("precision", "int8") == "int8" else "model.onnx"
            path = Path(snapshot_download(str(repo_or_path), revision=revision,
                local_files_only=local_files_only,
                allow_patterns=["model.json", "inference_config.json", "asset_manifest.json",
                    "tokenizer.json", "onnx/" + graph]))
        return cls(path, **kwargs)

    def predict(self, text, *, types=None):
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if types is None:
            selected = self.types
        else:
            if isinstance(types, str):
                raise TypeError("types must be a sequence of label names")
            selected = tuple(types)
            if any(t not in self.types for t in selected):
                raise ValueError("types contains an unsupported label")
            selected = tuple(t for t in self.types if t in set(selected))
        if not text or not selected:
            return []
        with self._lock:
            encoding = self.tokenizer.encode(text)
            entities = []
            for part in [encoding] + encoding.overflowing:
                arrays = {k: np.asarray([v], dtype=np.int64) for k, v in
                    [("input_ids", part.ids), ("attention_mask", part.attention_mask),
                     ("token_type_ids", part.type_ids)] if k in self.input_names}
                logits = self.session.run(["ner_logits"], arrays)[0]
                if logits.shape != (1, len(part.ids), len(self.types), 3):
                    raise ValueError("unexpected model output shape")
                if not np.isfinite(logits).all():
                    raise ValueError("non-finite model output")
                tags = logits[0].argmax(-1)
                for label in selected:
                    current, column = None, self.types.index(label)
                    for index, (start, end) in enumerate(part.offsets):
                        tag = tags[index, column]
                        if end <= start or tag == 0:
                            current = None
                            continue
                        if tag == 1 or current is None:
                            current = {"type": label, "start": start, "end": end}
                            entities.append(current)
                        else:
                            current["end"] = end
        unique = {(e["type"], e["start"], e["end"]): e for e in entities}
        result = []
        for label in selected:
            for entity in sorted((e for e in unique.values() if e["type"] == label),
                                 key=lambda e: (e["start"], e["end"])):
                if result and result[-1]["type"] == label and entity["start"] < result[-1]["end"]:
                    result[-1]["end"] = max(result[-1]["end"], entity["end"])
                else:
                    result.append(entity.copy())
        for entity in result:
            if not 0 <= entity["start"] < entity["end"] <= len(text):
                raise ValueError("invalid model output offsets")
            entity["text"] = text[entity["start"]:entity["end"]]
        return result

    def predict_many(self, texts, *, types=None):
        """Sequential convenience API; this does not imply native GPU batching."""
        if isinstance(texts, str):
            raise TypeError("texts must be a sequence of strings")
        return [self.predict(text, types=types) for text in texts]

    def mask(self, text, *, types=None, replacement="[PII]"):
        return mask_text(text, self.predict(text, types=types), replacement)

