package bee.zipper.core.cpgcreation.php.passes

import bee.zipper.core.cpgcreation.php.tagger.FeatureTagger
import bee.zipper.core.cpgcreation.php.tagger.PhpFeature.GlobalDataDependency
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, DiffGraphBuilder, EdgeTypes, Operators}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import org.slf4j.LoggerFactory

import scala.collection.mutable

/** Binds array arguments to the element reads of the callee's parameter.
  *
  * PHP stores a function argument and a parameter in the same memory slot, so element reads of a parameter are backed
  * by whatever lives in the argument variable. When one file builds an array (`$page["body"] = ...`) and hands it to a
  * function declared in another file (`dvwaHtmlEcho($page)`), only the variable travels with the parameter - the
  * element definitions do not - so `$parameter["body"]` inside the callee never sees the value. This pass bridges each
  * literal element write of the argument variable to the matching element read of the callee parameter.
  */
class ArrayParamFlowPass(cpg: Cpg) extends CpgPass(cpg) {
  import ArrayParamFlowPass.*

  private val logger = LoggerFactory.getLogger(this.getClass)

  override def run(builder: DiffGraphBuilder): Unit = {
    val writes: Map[Long, Map[String, Map[String, mutable.ArrayBuffer[CfgNode]]]] = literalElementWritesByMethod()
    var edges                                                                     = 0
    var sites                                                                     = 0

    val readsByMethod: Map[Long, List[Call]] =
      cpg.call(Operators.indexAccess).toList.groupBy[Long](read => enclosingMethod(read).map(_.id).getOrElse(-1L))

    cpg.call.foreach { call =>
      val arguments = call.argument.toList
      if (arguments.nonEmpty) {
        val callerWrites = enclosingMethod(call).map(_.id).flatMap(id => writes.get(id))
        callerWrites.foreach { byVar =>
          val callees = cpg.method.nameExact(call.name).filter(_.parameter.size == arguments.size).toList
          callees.foreach { callee =>
            val reads    = readsByMethod.getOrElse(callee.id, Nil)
            var usedSite = false
            callee.parameter.foreach { parameter =>
              arguments.lift(parameter.index - 1).flatMap(argument => byVar.get(argument.code)).foreach { byKey =>
                val parameterReads = reads.filter { read =>
                  (read.argumentOption(1), read.argumentOption(2)) match {
                    case (Some(base: Identifier), Some(keyNode)) =>
                      base.code.stripPrefix("$") == parameter.name.stripPrefix("$") &&
                      literalKey(keyNode).exists(byKey.contains)
                    case _ => false
                  }
                }
                parameterReads.foreach { read =>
                  val key = read.argumentOption(2).flatMap(literalKey).getOrElse("")
                  byKey.getOrElse(key, mutable.ArrayBuffer.empty).take(maxReadsPerKey).foreach { value =>
                    builder.addEdge(value, read, EdgeTypes.REACHING_DEF)
                    FeatureTagger.bind(builder, read, GlobalDataDependency)
                    edges += 1
                  }
                  usedSite = true
                }
              }
            }
            if (usedSite) sites += 1
          }
        }
      }
    }

    logger.info(s"Bridged $edges value flows through $sites array parameters")
  }

  /** method id -> variable -> key -> values assigned through `$variable["key"] = value` in that method. */
  private def literalElementWritesByMethod(): Map[Long, Map[String, Map[String, mutable.ArrayBuffer[CfgNode]]]] = {
    val result = mutable.Map.empty[Long, mutable.Map[String, mutable.Map[String, mutable.ArrayBuffer[CfgNode]]]]
    cpg.call.filter(call => assignmentOperators.contains(call.name)).foreach { assignment =>
      (assignment.argumentOption(1), assignment.argumentOption(2)) match {
        case (Some(index: Call), Some(value)) if index.name == Operators.indexAccess =>
          (index.argumentOption(1), index.argumentOption(2)) match {
            case (Some(base: Identifier), Some(keyNode)) =>
              literalKey(keyNode).foreach { key =>
                enclosingMethod(assignment).foreach { method =>
                  val byVar  = result.getOrElseUpdate(method.id, mutable.Map.empty)
                  val byKey  = byVar.getOrElseUpdate(base.code, mutable.Map.empty)
                  val values = byKey.getOrElseUpdate(key, mutable.ArrayBuffer.empty)
                  values += value
                }
              }
            case _ => ()
          }
        case _ => ()
      }
    }
    result.map { case (method, byVar) => method -> byVar.map { case (v, byKey) => v -> byKey.toMap }.toMap }.toMap
  }
}

object ArrayParamFlowPass {

  private val maxReadsPerKey = 60

  /** Plain assignment, `.=`, `+=` and the other arithmetic assignments all write an element. */
  private val assignmentOperators: List[String] = List(
    Operators.assignment,
    "<operator>.assignmentConcat",
    "<operator>.assignmentPlus",
    "<operator>.assignmentMinus",
    "<operator>.assignmentMultiplication",
    "<operator>.assignmentDivision",
    "<operator>.assignmentModulo",
    "<operator>.assignmentAnd",
    "<operator>.assignmentOr"
  )

  private def literalKey(node: Expression): Option[String] = node match {
    case literal: Literal =>
      val code = literal.code.trim
      if (code.length >= 2 && (code.head == '"' || code.head == '\'')) Some(code.drop(1).dropRight(1))
      else if (code.matches("""-?\d+""")) Some(code)
      else None
    case identifier: Identifier if identifier.code.matches("""-?\d+""") => Some(identifier.code)
    case _                                                              => None
  }

  private def enclosingMethod(node: AstNode): Option[Method] = {
    var current: AstNode = node
    while (current != null) {
      current match {
        case method: Method => return Some(method)
        case _              => current = current.astParent
      }
    }
    None
  }
}
