package bee.zipper.core.cpgcreation.php.passes

import bee.zipper.core.cpgcreation.php.tagger.FeatureTagger
import bee.zipper.core.cpgcreation.php.tagger.PhpFeature.GlobalDataDependency
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, DiffGraphBuilder, EdgeTypes, Operators}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import org.slf4j.LoggerFactory

/** A database row is copied field by field into an object with a variable property name.
  *
  * WordPress hydrates its models this way:
  *
  * {{{
  *   foreach ( get_object_vars( $post ) as $key => $value ) {
  *       $this->$key = $value;
  *   }
  * }}}
  *
  * The property name only exists at runtime, so no static field bridge can key it. The row value is therefore tied to
  * the reads of the user-visible fields (title, content, excerpt, comment text) that are taken from objects produced by
  * the getters (`$post = get_post( $id ); $post->post_title`).
  */
class RowHydrationFlowPass(cpg: Cpg) extends CpgPass(cpg) {
  private val logger = LoggerFactory.getLogger(getClass)

  private val contentFields = Set(
    "post_title",
    "post_content",
    "post_excerpt",
    "comment_content",
    "comment_author",
    "comment_author_email",
    "comment_author_url"
  )

  private val maxReadsPerSite = 200

  private def literalText(node: CfgNode): Option[String] = node match {
    case literal: Literal if literal.code.nonEmpty && (literal.code.head == '\'' || literal.code.head == '"') =>
      Some(literal.code.stripPrefix("'").stripSuffix("'").stripPrefix("\"").stripSuffix("\""))
    case _ => None
  }

  private def isDynamicPropertyWrite(assignment: Call): Boolean =
    assignment.argumentOption(1).exists {
      case fieldAccess: Call if fieldAccess.name == Operators.fieldAccess && fieldAccess.argument.size >= 2 =>
        fieldAccess.argumentOption(2).exists {
          case _: Literal => false
          case _          => true
        }
      case _ => false
    }

  /** Variables that hold a WordPress object: `$post = get_post( $id )`. */
  private def objectGetters(method: Method): Set[String] =
    method.ast.isCall
      .filter(_.name.startsWith("get_"))
      .flatMap(call =>
        call.astParent.collect {
          case assignment: Call if assignment.name == Operators.assignment =>
            assignment.argumentOption(1).toList
        }.flatten
      )
      .collect { case identifier: Identifier => identifier.code }
      .toSet

  /** Rows handed to the hydrating constructor: `$post = new WP_Post( $post )`. */
  private def constructorArguments(className: String): List[CfgNode] =
    cpg.call
      .filter(call => call.code.startsWith("new "))
      .filter(call => call.code.drop(4).trim.toLowerCase.startsWith(className.toLowerCase))
      .flatMap(_.argumentOption(1))
      .toList

  override def run(builder: DiffGraphBuilder): Unit = {
    val readsByMethod: Map[Method, List[Call]] = cpg.method.ast.isCall
      .filter(_.name == Operators.fieldAccess)
      .filter(call => call.argumentOption(2).flatMap(literalText).exists(contentFields.contains))
      .filter(call => call.argumentOption(1).exists(_.isInstanceOf[Identifier]))
      .toList
      .groupBy(call => call.method)

    val getterCache = scala.collection.mutable.Map.empty[Method, Set[String]]

    var edges = 0
    var sites = 0

    cpg.method.ast.isCall.filter(_.name == Operators.assignment).foreach { assignment =>
      if (isDynamicPropertyWrite(assignment)) {
        val method    = assignment.method
        val className = method.typeDecl.name.headOption.getOrElse("")
        val row = assignment.method.ast.isCall
          .filter(_.name == "get_object_vars")
          .flatMap(_.argumentOption(1))
          .headOption
        // Only a real hydration site counts: the row comes from `get_object_vars`. The values that reach the object are
        // the row itself, the argument of the constructor that receives it, and the value copied into the property.
        val values: List[CfgNode] = row.toList ++
          (if (className.nonEmpty) constructorArguments(className) else Nil) ++ assignment.argumentOption(2).toList
        if (row.nonEmpty && values.nonEmpty) {
          values.foreach(value => builder.addEdge(value, assignment, EdgeTypes.REACHING_DEF))
          FeatureTagger.bind(builder, assignment, GlobalDataDependency)
          edges += values.size
          var bridged = 0
          readsByMethod.foreach { case (readMethod, reads) =>
            if (bridged < maxReadsPerSite) {
              val getters = getterCache.getOrElseUpdate(readMethod, objectGetters(readMethod))
              // A reader either holds an object produced by a WordPress getter (`$post = get_post( $id )`) or receives
              // it as a parameter of a getter itself (`get_the_title( $post )`), which is how the template tags read it.
              val parameters = readMethod.parameter.name.toSet
              reads
                .filter(read =>
                  read.argumentOption(1).exists(node => getters.contains(node.code) || parameters.contains(node.code))
                )
                .take(maxReadsPerSite - bridged)
                .foreach { read =>
                  values.foreach { value =>
                    builder.addEdge(value, read, EdgeTypes.REACHING_DEF)
                    FeatureTagger.bind(builder, read, GlobalDataDependency)
                  }
                  bridged += 1
                  edges += values.size
                }
            }
          }
          sites += 1
        }
      }
    }

    if (sites > 0) logger.info(s"Bridged $edges value flows through $sites row hydration sites")
  }
}
