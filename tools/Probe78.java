import io.shiftleft.codepropertygraph.generated.Cpg;
import io.shiftleft.codepropertygraph.generated.nodes.*;
import io.shiftleft.semanticcpg.language.*;
import java.nio.file.Paths;
import java.util.*;

public class Probe78 {
  public static void main(String[] args) throws Exception {
    Cpg cpg = Cpg.withStorage(Paths.get(args[0]), false);
    Map<String, Integer> counts = new TreeMap<>();
    scala.collection.Iterator<io.shiftleft.codepropertygraph.generated.nodes.StoredNode> it = cpg.graph().allNodes();
    while (it.hasNext()) {
      io.shiftleft.codepropertygraph.generated.nodes.StoredNode n = it.next();
      if (n instanceof Call) {
        String nm = String.valueOf(n.propertiesMap().get("NAME"));
        if (nm.contains("conditional") || nm.contains("ternary")) {
          counts.merge(nm, 1, Integer::sum);
        }
      }
    }
    System.out.println("operator names: " + counts);
    cpg.close();
  }
}
