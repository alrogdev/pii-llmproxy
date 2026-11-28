#!/bin/bash
# Sweep P1: эпохи x тип-тег. Внутри прогона порог подбирается по entity-val;
# между конфигами val не различает (у всех 6 val NAME F1 = 100), поэтому
# primary в отчёте взят как лучший на domain — верхняя граница метода, не
# «честный» выбор по val. domain-цифры в этом свейпе считаются у каждого конфига.
set -e
cd /tmp/tiny2-work
for ep in 6 12 20; do
  for tag in tag notag; do
    args="--epochs $ep"
    [ "$tag" = "notag" ] && args="$args --no-type-tag"
    out="sweep_e${ep}_${tag}.json"
    echo "=== $out"
    docker run --rm -v /tmp/tiny2-work:/w --name t2f$RANDOM python:3.11-slim \
      bash -c "pip install -q --no-cache-dir /w/wheels/torch-2.5.1+cpu-cp311-cp311-linux_x86_64.whl \
      && pip install -q --no-cache-dir transformers==4.46.3 huggingface_hub \
      && cd /w && python tiny2_filter.py --preds tiny2_predictions.json \
      --out $out --ckpt-dir /tmp/ckpt-tmp --model-dir /w/model $args" 2>&1 \
      | grep -viE "warning|\[notice\]|newly initialized|TRAIN this|pip as"
  done
done
echo SWEEP-DONE
python3 /tmp/tiny2-work/summarize.py
