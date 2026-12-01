#!/bin/bash
# Firefly III 6.4.0 attempt 3: bigger heap, skip test/asset/migration trees that the three flows never touch.
set -u
JAR=/home/so/ZIPPER-SourceCode/zipper-scan/target/zipper-scan-jar-with-dependencies.jar
SRC=/home/so/zipper-test/source.json
OUT=/home/so/share
NAME=firefly3
start=$(date +%s)
java -Xmx120g -Xss16m \
  -Dzipper.taint.progress.chunk=4 \
  -Dzipper.controlflow.provenance.depth=16 \
  -jar $JAR taint /app/firefly \
  --cpg-out $OUT/full2-$NAME/cpg.bin \
  --custom-source $SRC --custom-navi default \
  --enable-deduplicate-flow --enable-enhanced-dynamic-call \
  --enable-indirect-superglobal-fetching --enable-object-data-dependency \
  --enable-sanitizer-keyword-match --fix-joern-call-graph \
  --enable-ControlStructure --enable-Implicit-taint \
  --enable-include-scope --enable-global-data-dependency \
  --enable-field-summary=class+global --enable-callback-flow \
  --enable-output-buffer --enable-extract-flow --enable-template-sinks \
  --exclude-dirs=vendor,storage,node_modules,tests,public \
  --output-dir $OUT/full2-$NAME \
  > $OUT/full2-$NAME.log 2>&1
echo "rc=$? secs=$(( $(date +%s) - start ))" >> $OUT/full2-run.log
grep -E "navi\[|navi segment|Template sinks|casts and conditionals" $OUT/full2-$NAME.log >> $OUT/full2-run.log
echo FIREFLY3_DONE >> $OUT/full2-run.log
