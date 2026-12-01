package bee.zipper.core.cpgcreation.php.passes

import bee.zipper.core.cpgcreation.php.tagger.FeatureTagger
import bee.zipper.core.cpgcreation.php.tagger.PhpFeature.GlobalDataDependency
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, DiffGraphBuilder, EdgeTypes, Operators}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import org.slf4j.LoggerFactory

/** An array literal (`$d = ['name' => $_GET['name']]`) is compiled into three steps:
  *
  * {{{
  * $tmp0 = array()
  * $tmp0["name"] = $_GET["name"]
  * $d = $tmp0
  * }}}
  *
  * The element write exists, but it lands on the temporary variable, and the plain variable copy that follows (`$d =
  * $tmp0`) does not carry the element definitions to `$d`. The memory model only knows defined values for element
  * pointers (`ArrayIndexPtr`), never for a whole-array copy, so a read like `$d["name"]` finds no reaching definition
  * and every value carried inside an array literal is lost - which is the normal way PHP frameworks pack request data
  * (`$data`, event payloads, view context arrays).
  *
  * This pass restores that hop: when a variable that received literal element writes is copied into another variable,
  * the written values are connected to the matching element reads of the target variable in the same method. Reads are
  * matched by literal key, so only reads of the same entry are bridged and no other key inherits the value.
  */
class ArrayCopyFlowPass(cpg: Cpg) extends CpgPass(cpg) {
  import ArrayCopyFlowPass.*

  private val logger = LoggerFactory.getLogger(this.getClass)

  override def run(builder: DiffGraphBuilder): Unit = {
    var sites = 0
    var edges = 0

    val assignmentsByMethod = cpg.call(Operators.assignment).toList.groupBy(enclosingMethod)
    val indexReadsByMethod  = cpg.call(Operators.indexAccess).toList.groupBy(enclosingMethod)

    assignmentsByMethod.foreach { case (methodId, assignments) =>
      // literal element writes: `$b["k"] = value`
      val elementWrites = scala.collection.mutable.Map.empty[String, List[(String, CfgNode)]]
      assignments.foreach { assignment =>
        assignment.argumentOption(1).foreach {
          case index: Call if index.name == Operators.indexAccess =>
            for {
              base <- index.argumentOption(1)
              key <- index.argumentOption(2).flatMap {
                case literal: Literal => literalCode(literal)
                case _                => None
              }
              value <- assignment.argumentOption(2)
            } elementWrites.updateWith(base.code) { current =>
              Some(current.getOrElse(Nil) :+ (key -> value))
            }
          case _ =>
        }
      }

      if (elementWrites.nonEmpty) {
        // plain variable copies: `$a = $b`, followed transitively while the target is itself copied
        val carried = scala.collection.mutable.Map.empty[String, List[(String, CfgNode)]]
        var changed = true
        while (changed) {
          changed = false
          assignments.foreach { assignment =>
            val left = assignment.argumentOption(1).collect { case identifier: Identifier => identifier.code }
            val rights = assignment.argumentOption(2).toList.flatMap {
              case identifier: Identifier => List(identifier.code)
              // `$d = ['name' => $v]` is lowered to `$d = <block>` holding the temporary array and the element write
              case block: Block => block.ast.isIdentifier.map(_.code).toList.distinct
              case _            => Nil
            }
            for {
              leftVariable <- left
              right        <- rights
            } {
              val values = carried.getOrElse(right, Nil) ++ elementWrites.getOrElse(right, Nil)
              if (values.nonEmpty && carried.getOrElse(leftVariable, Nil).size < values.size) {
                carried.update(leftVariable, values)
                changed = true
              }
            }
          }
        }

        carried.foreach { case (target, values) =>
          if (!elementWrites.contains(target)) {
            val reads = indexReadsByMethod
              .getOrElse(methodId, Nil)
              .filter(read => read.argumentOption(1).exists(_.code == target))
            reads.foreach { read =>
              read
                .argumentOption(2)
                .flatMap {
                  case literal: Literal => literalCode(literal)
                  case _                => None
                }
                .foreach { key =>
                  values.filter(_._1 == key).take(maxReadsPerKey).foreach { case (_, value) =>
                    builder.addEdge(value, read, EdgeTypes.REACHING_DEF)
                    FeatureTagger.bind(builder, value, GlobalDataDependency)
                    edges += 1
                  }
                }
            }
            sites += 1
          }
        }
      }
    }

    if (edges > 0)
      logger.info(s"Bridged $edges value flows through $sites array copies over ${assignmentsByMethod.size} methods")
  }

  private def enclosingMethod(assignment: Call): Long = {
    var current: AstNode = assignment
    var result           = -1L
    var done             = false
    while (!done) {
      current match {
        case method: Method =>
          result = method.id
          done = true
        case _ =>
          val parent = current.astParent
          if (parent == null) done = true else current = parent
      }
    }
    result
  }

  private def literalCode(literal: Literal): Option[String] = {
    val code = literal.code.trim
    if (
      code.length >= 2 && (code.startsWith("\"") && code.endsWith("\"") || code.startsWith("'") && code.endsWith("'"))
    )
      Some(code.substring(1, code.length - 1))
    else if (code.matches("[0-9]+")) Some(code)
    else None
  }
}

object ArrayCopyFlowPass {
  private val maxReadsPerKey = 40
}
