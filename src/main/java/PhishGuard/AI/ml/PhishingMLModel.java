
package PhishGuard.AI.ml;

import java.io.FileReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Random;

import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;

import weka.classifiers.Evaluation;
import weka.classifiers.trees.RandomForest;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instances;
import weka.core.SerializationHelper;

public class PhishingMLModel {

    private static final String DATASET =
        "ml-model/PhiUSIIL_Phishing_URL_Dataset.csv";

    public void trainModel() throws Exception {

        ArrayList<Attribute> attributes = new ArrayList<>();

        for (String feature : URLFeatureExtractor.FEATURES) {
            attributes.add(new Attribute(feature));
        }

        ArrayList<String> labels =
            new ArrayList<>(Arrays.asList("0", "1"));

        attributes.add(new Attribute("label", labels));

        Instances data = new Instances(
            "PhishingURLDataset", attributes, 1000
        );

        data.setClassIndex(data.numAttributes() - 1);

        long rowCount = 0;

        try (
            FileReader reader = new FileReader(DATASET);

            CSVParser parser = CSVFormat.DEFAULT.builder()
                .setHeader()
                .setSkipHeaderRecord(true)
                .get()
                .parse(reader)
        ) {

            for (CSVRecord record : parser) {

                try {

                    String url = record.get(0).trim();
String label = record.get("label").trim();
                    if (record.getRecordNumber() <= 3) {
    System.out.println("URL = [" + url + "]");
    System.out.println("Label = [" + label + "]");
}

                    if (url.isEmpty()
                        || (!label.equals("0")
                        && !label.equals("1"))) {
                        continue;
                    }

                    double[] features =
                        URLFeatureExtractor.extract(url);

                    double[] values =
                        new double[data.numAttributes()];

                    for (int i = 0; i < features.length; i++) {
                        values[i] = features[i];
                    }

                    values[features.length] =
                        Double.parseDouble(label);

                    data.add(new DenseInstance(1.0, values));

                    rowCount++;

                } catch (Exception rowError) {

    System.out.println(
        "Error in record "
        + record.getRecordNumber()
        + ": " + rowError.getMessage()
    );
}
            }
        }

        System.out.println("Dataset loaded successfully!");
        System.out.println("Valid records: " + rowCount);

        // Shuffle and split dataset into 80% training and 20% testing
        data.randomize(new Random(42));
        data.stratify(5);

        Instances trainingData = data.trainCV(5, 0);
        Instances testingData = data.testCV(5, 0);

        System.out.println("Training records: "
            + trainingData.numInstances());

        System.out.println("Testing records: "
            + testingData.numInstances());

        // Train Random Forest
        System.out.println("\nTraining Random Forest model...");

        RandomForest randomForest = new RandomForest();

        randomForest.setNumIterations(100);
        randomForest.setMaxDepth(15);

        randomForest.buildClassifier(trainingData);

        System.out.println("Model training completed!");

        // Evaluate using unseen testing data
        Evaluation evaluation = new Evaluation(trainingData);

        evaluation.evaluateModel(randomForest, testingData);

        System.out.println("\n========== MODEL EVALUATION ==========");

        System.out.printf(
            "Accuracy: %.2f%%%n",
            evaluation.pctCorrect()
        );

        System.out.printf(
            "Phishing Precision: %.4f%n",
            evaluation.precision(0)
        );

        System.out.printf(
            "Phishing Recall: %.4f%n",
            evaluation.recall(0)
        );

        System.out.printf(
            "Phishing F1 Score: %.4f%n",
            evaluation.fMeasure(0)
        );

        System.out.println("\nConfusion Matrix:");

        System.out.println(evaluation.toMatrixString());

        System.out.println("======================================");

        // Save evaluated model
        SerializationHelper.write(
            "ml-model/phishing-model.model",
            randomForest
        );

        System.out.println("\nModel saved successfully!");
    }

    public static void main(String[] args) {

        try {
            new PhishingMLModel().trainModel();

        } catch (Exception e) {

            System.err.println("ML training failed:");
            e.printStackTrace();
        }
    }
}
