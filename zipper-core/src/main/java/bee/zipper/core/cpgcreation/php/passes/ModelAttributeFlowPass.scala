package bee.zipper.core.cpgcreation.php.passes

import bee.zipper.core.cpgcreation.php.tagger.FeatureTagger
import bee.zipper.core.cpgcreation.php.tagger.PhpFeature.GlobalDataDependency
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, DiffGraphBuilder, EdgeTypes, Operators}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import org.slf4j.LoggerFactory

/** Framework models are filled from arrays and only later persisted.
  *
  * Laravel style applications do not assign model fields one by one; the request data is carried in an array and handed
  * to the model:
  *
  * {{{
  *   $data = $request->getPiggyBankData();   // ['name' => ...]
  *   $piggyBank->fill( $data );
  *   $piggyBank->save();
  * }}}
  *
  * The array keys only exist at runtime, so neither a field bridge nor a call argument chain sees them. The pass ties
  * the values handed to `fill`/`setAttribute` (and the right hand side of a plain `$model->field = $value`) to the
  * model variable itself, which is what the write sinks (`save`, `update`, ...) take as their argument.
  */
class ModelAttributeFlowPass(cpg: Cpg) extends CpgPass(cpg) {
  private val logger = LoggerFactory.getLogger(getClass)

  private val fillCalls = Set("fill", "forcefill", "setattribute", "setrawattributes", "mergeattributes")

  private val maxUsesPerWrite = 60

  private def receiverName(call: Call): Option[String] =
    call.receiver.headOption.collect { case identifier: Identifier => identifier.code.trim }

  override def run(builder: DiffGraphBuilder): Unit = {
    var edges = 0
    var sites = 0

    cpg.method.foreach { method =>
      val modelUses = method.ast.isIdentifier.toList

      def link(values: List[CfgNode], model: String, site: CfgNode): Unit = {
        val targets = modelUses.filter(_.code.trim == model).take(maxUsesPerWrite)
        if (targets.nonEmpty && values.nonEmpty) {
          values.foreach(value => builder.addEdge(value, site, EdgeTypes.REACHING_DEF))
          targets.foreach { target =>
            values.foreach(value => builder.addEdge(value, target, EdgeTypes.REACHING_DEF))
          }
          FeatureTagger.bind(builder, site, GlobalDataDependency)
          targets.foreach(target => FeatureTagger.bind(builder, target, GlobalDataDependency))
          edges += values.size * (targets.size + 1)
          sites += 1
        }
      }

      // `$model->fill($data)`, `$model->setAttribute('field', $value)`
      method.ast.isCall
        .filter(call => fillCalls.contains(call.name.toLowerCase))
        .foreach { call =>
          receiverName(call).foreach { model =>
            val values = call.argument.toList.flatMap { argument =>
              val entries = argument.ast.isCall
                .filter(_.name == Operators.indexAccess)
                .flatMap(_.argumentOption(2).toList)
                .toList
              argument :: entries
            }
            link(values, model, call)
          }
        }

      // `$model->field = $value`
      method.ast.isCall
        .filter(_.name == Operators.assignment)
        .foreach { assignment =>
          val fieldWrite = assignment.argumentOption(1).collect {
            case fieldAccess: Call if fieldAccess.name == Operators.fieldAccess => fieldAccess
          }
          for {
            fieldAccess <- fieldWrite
            model       <- fieldAccess.argumentOption(1).collect { case identifier: Identifier => identifier.code.trim }
            value       <- assignment.argumentOption(2)
          } link(List(value), model, assignment)
        }
    }

    if (sites > 0) logger.info(s"Bridged $edges value flows through $sites model attribute writes")
  }
}
