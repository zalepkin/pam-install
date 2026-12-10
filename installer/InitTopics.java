import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Properties;
import java.util.concurrent.ExecutionException;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.common.errors.TopicExistsException;

class InitTopics {
    public static void main(String[] args) throws Exception {
        Properties config = new Properties();
        if (args.length == 2) {
            try (InputStream input = Files.newInputStream(Path.of(args[1]))) {
                config.load(input);
            }
        }
        config.put("bootstrap.servers", args[0]);
        String names = System.getenv("KAFKA_TOPIC_LIST").trim();
        if (names.isEmpty()) throw new IllegalArgumentException("Empty KAFKA_TOPIC_LIST");
        var requested = new LinkedHashSet<>(Arrays.asList(names.split("\\s+")));
        try (Admin admin = Admin.create(config)) {
            var present = admin.listTopics().names().get();
            var topics = new ArrayList<NewTopic>();
            for (String name : requested) {
                if (!present.contains(name)) {
                    topics.add(new NewTopic(name, 1, (short) 1));
                }
            }
            int existing = requested.size() - topics.size();
            var results = admin.createTopics(topics).values();
            for (var entry : results.entrySet()) {
                try {
                    entry.getValue().get();
                } catch (ExecutionException error) {
                    if (!(error.getCause() instanceof TopicExistsException)) {
                        throw new IllegalStateException("Topic " + entry.getKey(), error.getCause());
                    }
                    existing++;
                }
            }
            System.out.printf("Kafka topics ready: %d, already present: %d%n", requested.size(), existing);
        }
    }
}
