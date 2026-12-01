#!/bin/bash
# Re-run yeswiki and PhoenixCart with the current jar so every app uses one version.
set -u
JAR=/home/so/ZIPPER-SourceCode/zipper-scan/target/zipper-scan-jar-with-dependencies.jar
SRC=/home/so/zipper-test/source.json
OUT=/home/so/share
LOG=$OUT/full2-run.log

run_one() {
  local name=$1 dir=$2 excludes=$3 heap=$4
  local start=$(date +%s)
  java -Xmx${heap} -Xss16m \
    -Dzipper.taint.progress.chunk=4 \
    -Dzipper.controlflow.provenance.depth=16 \
    -jar $JAR taint $dir \
    --cpg-out $OUT/full2-$name/cpg.bin \
    --custom-source $SRC --custom-navi default \
    --enable-deduplicate-flow --enable-enhanced-dynamic-call \
    --enable-indirect-superglobal-fetching --enable-object-data-dependency \
    --enable-sanitizer-keyword-match --fix-joern-call-graph \
    --enable-ControlStructure --enable-Implicit-taint \
    --enable-include-scope --enable-global-data-dependency \
    --enable-field-summary=class+global --enable-callback-flow \
    --enable-output-buffer --enable-extract-flow --enable-template-sinks \
    --exclude-dirs=$excludes \
    --output-dir $OUT/full2-$name \
    > $OUT/full2-$name.log 2>&1
  local rc=$?
  echo "$name rc=$rc secs=$(( $(date +%s) - start ))" >> $LOG
  grep -E "navi\[|navi segment" $OUT/full2-$name.log >> $LOG 2>/dev/null
}

run_one yeswiki    /app/yeswiki    vendor,cache,lang,docs 20g
run_one phoenix    /app/PhoenixCart vendor                 24g
echo ALLDONE2 >> $LOG
