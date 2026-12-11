# frozen_string_literal: true

Sequel.migration do
  change do
    create_table(:authorization_resource_types) do
      String :resource_type, primary_key: true, size: 200
      String :cardinality, null: false, default: 'multiple'
      check(Sequel.lit("cardinality IN ('single', 'multiple')"))
    end
  end
end
