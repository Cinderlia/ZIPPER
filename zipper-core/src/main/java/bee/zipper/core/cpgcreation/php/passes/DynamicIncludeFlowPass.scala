package bee.zipper.core.cpgcreation.php.passes

import bee.zipper.core.cpgcreation.php.tagger.FeatureTagger
import bee.zipper.core.cpgcreation.php.tagger.PhpFeature.GlobalDataDependency
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, DiffGraphBuilder, EdgeTypes, Operators}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import org.slf4j.LoggerFactory

/** Bridges the variables a dynamically included file defines into the including file.
  *
  * `require_once ROOT . "vulnerabilities/xss_r/source/{$vulnerabilityFile}"` names the included file at run time, so
  * the include scope pass cannot merge the two files and the values the included script writes into its globals
  * (`$html`, `$page`, ...) never reach the code that requires it. The candidate files can still be discovered from the
  * literal part of the path, which is what this pass does: every `<global>` script under that literal prefix
  * contributes its assigned values to the identifiers with the same name in the including method.
  */
class DynamicIncludeFlowPass(cpg: Cpg) extends CpgPass(cpg) {
  import DynamicIncludeFlowPass.*

  private val logger = LoggerFactory.getLogger(this.getClass)

  override def run(builder: DiffGraphBuilder): Unit = {
    val globalsByFile: Map[String, Method] =
      cpg.method.nameExact(globalMethodName).filter(_.filename.nonEmpty).map(method => method.filename -> method).toMap

    val writesByFile: Map[String, Map[String, List[CfgNode]]] = globalsByFile.map { case (file, method) =>
      file -> writtenVariables(method)
    }

    var edges = 0
    var sites = 0

    cpg.call.filter(call => includeNames.contains(call.name)).foreach { include =>
      val prefix = literalPrefix(include)
      logger.info(s"Dynamic include: ${include.code} -> prefix=${prefix.getOrElse("none")}")
      prefix.filter(_.contains("/")).foreach { path =>
        val includingFile = Option(include.method.filename).filter(_.nonEmpty)
        val candidates = writesByFile.filter { case (file, _) =>
          file != includingFile.getOrElse("") &&
          (file.contains(path) || file.endsWith(path.stripSuffix("/"))) &&
          sharesTopDirectory(path, file)
        }
        logger.info(s"Dynamic include: ${include.code} prefix=$path candidates=${candidates.size}")
        if (candidates.nonEmpty) {
          val identifiers = include.method.ast.isIdentifier.filter(id => id.code.startsWith("$")).toList.groupBy(_.code)
          candidates.foreach { case (_, writes) =>
            writes.foreach { case (variable, values) =>
              identifiers.get(variable).foreach { reads =>
                reads.take(maxReadsPerVariable).foreach { read =>
                  values.take(maxWritesPerVariable).foreach { value =>
                    builder.addEdge(value, read, EdgeTypes.REACHING_DEF)
                    FeatureTagger.bind(builder, read, GlobalDataDependency)
                    edges += 1
                  }
                }
                sites += 1
              }
            }
          }
        }
      }
    }

    logger.info(s"Bridged $edges value flows through $sites dynamic includes")
  }

  /** `$variable = value` and `$variable .= value` at the top level of a script, keyed by the written variable name. */
  private def writtenVariables(method: Method): Map[String, List[CfgNode]] = {
    val writes = method.ast.isCall
      .filter(call => call.name == Operators.assignment || call.name == assignmentConcat)
      .flatMap(call => call.argumentOption(1).zip(call.argumentOption(2)))
      .collect { case (target: Identifier, value) if target.code.startsWith("$") => target.code -> value }
      .toList
    writes.groupBy(_._1).map { case (variable, pairs) => variable -> pairs.map(_._2).distinct }
  }

  /** Longest literal fragment of the include argument that looks like a directory path. */
  private def literalPrefix(include: Call): Option[String] = {
    val fragments = include.argument.isLiteral.map(_.code).toList ++ include.argument.ast.isLiteral
      .map(_.code)
      .toList
    fragments
      .map(_.stripPrefix("\"").stripSuffix("\"").stripPrefix("'").stripSuffix("'"))
      .filter(_.contains("/"))
      .sortBy(-_.length)
      .headOption
  }

  private def sharesTopDirectory(prefix: String, file: String): Boolean = {
    val segments = prefix.split("/").filter(_.nonEmpty)
    segments.isEmpty || segments.take(1).forall(file.contains)
  }
}

object DynamicIncludeFlowPass {

  private val globalMethodName = "<global>"

  private val includeNames: Set[String] =
    Set("include", "include_once", "require", "require_once", "include_once_", "require_once_")

  private val assignmentConcat = "<operator>.assignmentConcat"

  private val maxReadsPerVariable  = 40
  private val maxWritesPerVariable = 20
}
